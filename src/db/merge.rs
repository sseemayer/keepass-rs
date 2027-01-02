//! Merging two versions of the same database.
//!
//! See [`Database::merge`][crate::Database::merge] for the entry point. The
//! types in this module describe what a merge changed, via the returned
//! [`MergeLog`].

use std::collections::{HashMap, HashSet};

use jiff::civil::DateTime;
use thiserror::Error;
use uuid::Uuid;

use crate::{
    db::{
        Attachment, AttachmentId, CustomIconId, Entry, EntryId, Group, GroupId, History, MoveGroupError, Times,
    },
    Database,
};

/// The kind of change a merge applied to an object.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum MergeEventType {
    /// The object existed only in the source and was created in the destination.
    Created,
    /// The object was deleted as a result of the merge.
    Deleted,
    /// The object was moved to a different location (parent group).
    LocationUpdated,
    /// The object's contents were updated from the source.
    Updated,
}

/// The object a [`MergeEvent`] applies to.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum MergeEventTarget {
    /// An entry, identified by its UUID.
    Entry(EntryId),
    /// A group, identified by its UUID.
    Group(GroupId),
    /// A custom icon, identified by its UUID.
    Icon(CustomIconId),
    /// A piece of database metadata.
    Meta(MetaField),
    /// The record of a deleted object, identified by the UUID of the deleted object.
    DeletedObject(Uuid),
}

/// A piece of database metadata that a merge can change, see [`MergeEventTarget::Meta`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MetaField {
    /// The database name.
    DatabaseName,
    /// The database description.
    DatabaseDescription,
    /// The default username for new entries.
    DefaultUsername,
    /// The database color.
    Color,
    /// The recycle bin group and whether the recycle bin is enabled.
    RecycleBin,
    /// The group containing entry templates.
    EntryTemplatesGroup,
    /// A database-wide custom data item, identified by its key.
    CustomData(String),
}

/// A single change applied to the destination database during a merge.
#[derive(Debug, Clone)]
pub struct MergeEvent {
    /// The object that was changed.
    pub target: MergeEventTarget,
    /// The kind of change that was applied.
    pub event_type: MergeEventType,
}

/// Errors while merge two databases
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum MergeError {
    /// An entry has two history items sharing the same timestamp, so their order is ambiguous.
    #[error("Found history entries with the same timestamp ({0}) for entry {1}.")]
    DuplicateHistoryEntries(DateTime, EntryId),

    /// A group could not be moved to its merged location.
    #[error(transparent)]
    MoveGroupError(#[from] MoveGroupError),

    /// The two databases have different root groups, so they are not versions of the same database.
    #[error("Cannot merge unrelated databases: destination root group {destination_root} differs from source root group {source_root}.")]
    UnrelatedDatabases {
        /// The ID of the destination database's root group.
        destination_root: GroupId,
        /// The ID of the source database's root group.
        source_root: GroupId,
    },
}

/// Record of everything a merge changed, returned by [`Database::merge`].
#[derive(Debug, Default, Clone)]
pub struct MergeLog {
    /// Non-fatal issues encountered during the merge.
    pub warnings: Vec<String>,
    /// The changes that were applied to the destination database.
    pub events: Vec<MergeEvent>,
}

impl Database {
    /// Merge a database with another version of the same database, applying the changes to self.
    ///
    /// This function will use the UUIDs to detect what entries and groups are the same.
    ///
    /// Returns [`MergeError::UnrelatedDatabases`] without changing self if the two databases have
    /// different root groups.
    pub fn merge(&mut self, other: &Database) -> Result<MergeLog, MergeError> {
        let destination_root = self.root().id();
        let source_root = other.root().id();
        if destination_root != source_root {
            return Err(MergeError::UnrelatedDatabases {
                destination_root,
                source_root,
            });
        }

        let mut log = MergeLog::default();
        merge_icons(self, other, &mut log)?;
        merge_groups(self, other, &mut log)?;
        merge_meta(self, other, &mut log);
        merge_deleted_objects(self, other, &mut log);

        Ok(log)
    }
}

/// Whether an object deleted at `deletion_time` was changed afterwards, at `update_time`.
fn updated_after_deletion(deletion_time: Option<DateTime>, update_time: Option<DateTime>) -> bool {
    match (deletion_time, update_time) {
        (Some(deletion_time), Some(update_time)) => update_time > deletion_time,
        (None, Some(_)) => true,
        (_, None) => false,
    }
}

fn group_last_update(group: &Group) -> Option<DateTime> {
    group.times.last_modification.max(group.times.location_changed)
}

fn deleted_group_times<'a>(
    groups: impl IntoIterator<Item = &'a GroupId>,
    db: &Database,
) -> HashMap<GroupId, Option<DateTime>> {
    groups
        .into_iter()
        .filter_map(|id| Some((*id, *db.deleted_objects.get(&id.uuid())?)))
        .collect()
}

/// Merge groups from `source` into `dest`, appending to a log of the merge process.
///
/// NOTE: this function will also call `merge_entries` to handle entries within the groups.
fn merge_groups(dest_db: &mut Database, source_db: &Database, log: &mut MergeLog) -> Result<(), MergeError> {
    let dest_groups = dest_db.groups.keys().cloned().collect::<HashSet<_>>();
    let source_groups = source_db.groups.keys().cloned().collect::<HashSet<_>>();

    // Temporarily keep groups deleted on either side until entries and group moves finish;
    // `prune_deleted_groups` removes the ones that remain empty and unchanged afterwards.
    let mut groups_to_add: HashSet<GroupId> = source_groups.difference(&dest_groups).copied().collect();
    let provisionally_restored = deleted_group_times(&groups_to_add, dest_db);

    // actually add groups from groups_to_add. Use a stack to ensure that parent groups are added as needed
    let mut add_stack = Vec::new();
    loop {
        // refill the stack if it's empty
        if add_stack.is_empty() {
            if let Some(&next) = groups_to_add.iter().next() {
                // refill the stack with an arbitrary group to re-add
                add_stack.push(next);
                groups_to_add.remove(&next);
            } else {
                // no more groups to re-add
                break;
            }
        }

        // get the current group from the stack
        #[allow(clippy::expect_used)] // stack is guaranteed to be non-empty
        let &id = add_stack.last().expect("non-empty queue");

        // get the desired parent of the group to be re-added
        #[allow(clippy::expect_used)] // id is guaranteed to exist in source
        let source = source_db.group(id).expect("source group exists");

        #[allow(clippy::expect_used)] // this would be a severe issue with the algorithm
        let parent_id = source.parent().expect("cannot re-add root").id();

        // does the parent exist in dest?
        if let Some(mut parent) = dest_db.group_mut(parent_id) {
            // yes - re-add the group
            #[allow(clippy::expect_used)] // id was selected from source_groups.difference(dest_groups)
            let mut dest_group = parent
                .add_group_with_id(id)
                .expect("group to be re-added should not exist yet");
            dest_group.times = source.times.clone();
            dest_group.name = source.name.clone();
            dest_group.notes = source.notes.clone();
            dest_group.tags = source.tags.clone();
            dest_group.icon = source.icon.clone();
            dest_group.custom_data = source.custom_data.clone();
            dest_group.is_expanded = source.is_expanded;
            dest_group.default_autotype_sequence = source.default_autotype_sequence.clone();
            dest_group.enable_autotype = source.enable_autotype;
            dest_group.enable_searching = source.enable_searching;
            dest_group.last_top_visible_entry = source.last_top_visible_entry;

            if !provisionally_restored.contains_key(&id) {
                log.events.push(MergeEvent {
                    target: MergeEventTarget::Group(id),
                    event_type: MergeEventType::Created,
                });
            }

            // success - remove the current item from the stack (it was already removed from the set)
            add_stack.pop();
        } else {
            // the parent does not exist yet - add it to the stack to be re-added first
            add_stack.push(parent_id);

            // since we will deal with the parent now, it doesn't need to be handled later
            groups_to_add.remove(&parent_id);
        }
    }

    let deleted_in_source = deleted_group_times(dest_groups.difference(&source_groups), source_db);

    merge_entries(dest_db, source_db, log)?;

    // re-compute the group set after additions so moves can target newly added groups
    let all_dest_groups = dest_db.groups.keys().cloned().collect::<HashSet<_>>();

    // Handle groups that already existed in both source and destination.
    let mut moves = Vec::new();
    let root_id = dest_db.root().id();
    for &id in dest_groups.intersection(&source_groups) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist
        let mut dest = dest_db.group_mut(id).unwrap();

        #[allow(clippy::unwrap_used)] // id is guaranteed to exist
        let source = source_db.group(id).unwrap();

        let dest_parent_id = dest.as_ref().parent().map(|p| p.id());
        let source_parent_id = source.parent().map(|p| p.id());

        // was the group moved?
        if dest_parent_id != source_parent_id {
            let dest_location_changed = dest.times.location_changed;
            let source_location_changed = source.times.location_changed;

            if let (Some(dlc), Some(slc)) = (dest_location_changed, source_location_changed) {
                if slc > dlc {
                    // the source group has been moved more recently than the destination group.
                    // try to move the destination group to the new location.

                    let Some(parent_id) = source.parent().map(|p| p.id()) else {
                        log.warnings.push(format!("Cannot move root group {}", id,));
                        continue;
                    };

                    if !all_dest_groups.contains(&parent_id) {
                        log.warnings.push(format!(
                            "Cannot move group {} to group {} because the group does not exist in the destination database.",
                            id,
                            parent_id,
                        ));
                        continue;
                    };

                    // to avoid creating cycles in situations where two groups swap their parent-child
                    // relationship, move all groups to root first and then to their final destination
                    moves.push((id, parent_id));
                    dest.move_to(root_id)?;
                    dest.times.location_changed = Some(slc);

                    log.events.push(MergeEvent {
                        target: MergeEventTarget::Group(id),
                        event_type: MergeEventType::LocationUpdated,
                    });
                }
            } else {
                log.warnings.push(format!(
                    "Cannot determine which group {} move is more recent because one of the groups does not have a location changed timestamp.",
                    id,
                ));
            }
        }

        let dest_last_modification = dest.times.last_modification.unwrap_or_else(|| {
            log.warnings.push(format!(
                "Destination group {} did not have a last modification timestamp",
                id
            ));
            Times::now()
        });

        let source_last_modification = source.times.last_modification.unwrap_or_else(|| {
            log.warnings.push(format!(
                "Source group {} did not have a last modification timestamp",
                id
            ));
            Times::epoch()
        });

        if dest_last_modification == source_last_modification {
            if have_groups_diverged(&dest, &source) {
                // Both sides changed the group within the same second (timestamps have no
                // finer resolution), or one side changed it without updating the timestamp.
                // There is no telling which change is newer: keep the destination's.
                log.warnings.push(format!(
                    "Group {} was changed on both sides at the same time {}; kept the destination's version.",
                    id, dest_last_modification,
                ));
            }
            continue;
        }

        if dest_last_modification > source_last_modification {
            // The destination group is more recent than the source group. Nothing to do.
            continue;
        }

        // The source group is more recent than the destination group. Update dest with source.
        dest.name = source.name.clone();
        dest.notes = source.notes.clone();
        dest.tags = source.tags.clone();
        dest.icon = source.icon.clone();
        dest.custom_data = source.custom_data.clone();
        dest.times.last_modification = source.times.last_modification.or(dest.times.last_modification);
        dest.times.expiry = source.times.expiry;
        dest.times.expires = source.times.expires;
        dest.is_expanded = source.is_expanded;
        dest.default_autotype_sequence = source.default_autotype_sequence.clone();
        dest.enable_autotype = source.enable_autotype;
        dest.enable_searching = source.enable_searching;
        dest.last_top_visible_entry = source.last_top_visible_entry;

        log.events.push(MergeEvent {
            target: MergeEventTarget::Group(id),
            event_type: MergeEventType::Updated,
        });
    }

    // perform all the moves that were queued up
    for (group_id, parent_id) in moves {
        #[allow(clippy::unwrap_used)] // group_id and parent_id are guaranteed to exist
        let mut group = dest_db.group_mut(group_id).unwrap();
        group.move_to(parent_id)?;
    }

    prune_deleted_groups(dest_db, &provisionally_restored, &deleted_in_source, log);

    Ok(())
}

/// Remove groups deleted on either side once empty, unless updated after deletion.
///
/// Pruning runs bottom-up so an entirely unused deleted subtree is removed as a whole.
fn prune_deleted_groups(
    dest_db: &mut Database,
    provisionally_restored: &HashMap<GroupId, Option<DateTime>>,
    deleted_in_source: &HashMap<GroupId, Option<DateTime>>,
    log: &mut MergeLog,
) {
    let mut prunable: Vec<(GroupId, Option<DateTime>)> = provisionally_restored
        .iter()
        .chain(deleted_in_source)
        .filter(|(id, deletion_time)| {
            dest_db
                .groups
                .get(id)
                .is_some_and(|group| !updated_after_deletion(**deletion_time, group_last_update(group)))
        })
        .map(|(id, deletion_time)| (*id, *deletion_time))
        .collect();
    prunable.sort_by_key(|(id, _)| id.uuid());

    loop {
        let count_before = prunable.len();
        prunable.retain(|&(id, deletion_time)| {
            let Some(group) = dest_db.groups.get(&id) else {
                return false;
            };
            let is_empty = group.entries.is_empty() && group.groups.is_empty();
            if !is_empty {
                return true;
            }

            #[allow(clippy::unwrap_used)] // the group exists, checked above
            dest_db.group_mut(id).unwrap().remove();

            if deleted_in_source.contains_key(&id) {
                dest_db.deleted_objects.insert(id.uuid(), deletion_time);
                log.events.push(MergeEvent {
                    target: MergeEventTarget::Group(id),
                    event_type: MergeEventType::Deleted,
                });
            }
            false
        });
        if prunable.len() == count_before {
            break;
        }
    }

    let mut surviving_restored: Vec<GroupId> = provisionally_restored
        .keys()
        .filter(|id| dest_db.groups.contains_key(id))
        .copied()
        .collect();
    surviving_restored.sort_by_key(|id| id.uuid());
    log.events
        .extend(surviving_restored.into_iter().map(|id| MergeEvent {
            target: MergeEventTarget::Group(id),
            event_type: MergeEventType::Created,
        }));
}

/// Attachment IDs belong to one database, so an entry taken from the source database has to
/// be pointed at attachments in the destination before it goes there.
///
/// Each source attachment is brought over once per merge: to an attachment in the destination
/// that holds the same data, or else to a copy of it. Data several source entries share stays
/// shared.
struct AttachmentImport<'a> {
    source_db: &'a Database,
    imported: HashMap<AttachmentId, AttachmentId>,
    /// Copies made in the destination, so the ones nothing ends up using can go again.
    copied: Vec<AttachmentId>,
}

impl<'a> AttachmentImport<'a> {
    fn new(source_db: &'a Database) -> Self {
        AttachmentImport {
            source_db,
            imported: HashMap::new(),
            copied: Vec::new(),
        }
    }

    fn import_id(&mut self, dest_db: &mut Database, source_id: AttachmentId) -> Option<AttachmentId> {
        if let Some(&dest_id) = self.imported.get(&source_id) {
            return Some(dest_id);
        }
        let source = self.source_db.attachments.get(&source_id)?;
        let dest_id = match dest_db.attachments.values().find(|a| a.data == source.data) {
            Some(existing) => existing.id,
            None => {
                let id = AttachmentId::next_free(dest_db);
                dest_db.attachments.insert(
                    id,
                    Attachment {
                        id,
                        entries: HashSet::new(),
                        data: source.data.clone(),
                    },
                );
                self.copied.push(id);
                id
            }
        };
        self.imported.insert(source_id, dest_id);
        Some(dest_id)
    }

    /// A copy of a source entry, and of its history, pointing at attachments in the destination.
    fn import_entry(&mut self, dest_db: &mut Database, source: &Entry) -> Entry {
        let mut entry = source.clone();
        self.import_attachments(dest_db, &mut entry);
        if let Some(history) = entry.history.as_mut() {
            for version in &mut history.entries {
                self.import_attachments(dest_db, version);
            }
        }
        entry
    }

    fn import_attachments(&mut self, dest_db: &mut Database, entry: &mut Entry) {
        let names: Vec<(String, AttachmentId)> = entry.attachments.drain().collect();
        for (name, source_id) in names {
            // an attachment missing from the source database has no data to bring over
            if let Some(dest_id) = self.import_id(dest_db, source_id) {
                entry.attachments.insert(name, dest_id);
            }
        }
    }

    /// Remove the copies that no entry ended up using.
    fn drop_unused(&self, dest_db: &mut Database) {
        for id in &self.copied {
            if dest_db.attachments.get(id).is_some_and(|a| a.entries.is_empty()) {
                dest_db.attachments.remove(id);
            }
        }
    }
}

/// Merge entries from `source` into `dest`, appending to a log of the merge process.
fn merge_entries(dest_db: &mut Database, source_db: &Database, log: &mut MergeLog) -> Result<(), MergeError> {
    let dest_entries = dest_db.entries.keys().cloned().collect::<HashSet<_>>();
    let source_entries = source_db.entries.keys().cloned().collect::<HashSet<_>>();
    let mut attachments = AttachmentImport::new(source_db);

    // Handle entries that exist only in source and might need to be added.
    for &id in source_entries.difference(&dest_entries) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist
        let source_entry = source_db.entry(id).unwrap();

        // was the entry deleted in dest?
        if let Some(deletion_time) = dest_db.deleted_objects.get(&id.uuid()) {
            // get the last modification or location change time in source.
            let source_update_time = source_entry
                .times
                .last_modification
                .or(source_entry.times.location_changed);

            match (deletion_time, source_update_time) {
                (Some(deletion_time), Some(source_update_time)) => {
                    // if the entry was deleted after its last modification time in source,
                    // do not re-add it
                    if *deletion_time >= source_update_time {
                        continue;
                    }
                }
                (Some(_), None) => {
                    // blank last update time in source - do not re-add the entry
                    continue;
                }
                (None, Some(_)) => {
                    // blank deletion time is probably older than concrete update time - re-add the
                    // entry
                }
                (None, None) => {
                    // both times are blank - do not re-add the entry
                    continue;
                }
            }

            // otherwise, we can re-add the entry
        }

        let parent_id = source_entry.parent().id();

        if !dest_db.groups.contains_key(&parent_id) {
            log.warnings.push(format!(
                "Cannot add entry {} because its parent group {} does not exist in the destination database.",
                id, parent_id,
            ));
            continue;
        }

        let imported = attachments.import_entry(dest_db, &source_entry);

        #[allow(clippy::expect_used)] // the parent group exists, checked above
        let mut parent = dest_db.group_mut(parent_id).expect("parent group exists");

        #[allow(clippy::expect_used)] // id was selected from source_entries.difference(dest_entries)
        let mut entry = parent
            .add_entry_with_id(id)
            .expect("entry to be (re-)added should not exist yet");

        *entry = imported;

        let attachment_ids = dest_db.entry_attachment_ids(id);
        dest_db.sync_attachment_refs(id, attachment_ids);

        log.events.push(MergeEvent {
            target: MergeEventTarget::Entry(id),
            event_type: MergeEventType::Created,
        });
    }

    // Handle entries that exist only in destination. These entries might need to be deleted.
    for &id in dest_entries.difference(&source_entries) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist
        let dest_entry = dest_db.entry_mut(id).unwrap();

        // was the entry deleted in source?
        if let Some(deletion_time) = source_db.deleted_objects.get(&id.uuid()) {
            let dest_update_time = dest_entry
                .times
                .last_modification
                .or(dest_entry.times.location_changed);

            if let (Some(deletion_time), Some(dest_update_time)) = (deletion_time, dest_update_time) {
                // if the entry was deleted and then later modified in dest, do not delete it
                if *deletion_time < dest_update_time {
                    continue;
                }
            }

            dest_entry.remove();
            dest_db.deleted_objects.insert(id.uuid(), *deletion_time);

            log.events.push(MergeEvent {
                target: MergeEventTarget::Entry(id),
                event_type: MergeEventType::Deleted,
            });
        }
    }

    // Handle entries that exist in both source and destination.
    for &id in dest_entries.intersection(&source_entries) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist in both dest and source
        let source_entry = attachments.import_entry(dest_db, &source_db.entry(id).unwrap());

        // what the entry refers to before the merge, to let go of what it no longer uses
        let mut attachment_ids = dest_db.entry_attachment_ids(id);

        #[allow(clippy::unwrap_used)] // id is guaranteed to exist in both dest and source
        let mut dest_entry = dest_db.entry_mut(id).unwrap();

        let dest_parent_id = dest_entry.as_ref().parent().id();
        let source_parent_id = source_entry.parent;

        // has the entry moved?
        if dest_parent_id != source_parent_id {
            // which move is more recent?
            let source_location_changed = source_entry.times.location_changed;
            let dest_location_changed = dest_entry.times.location_changed;
            if let (Some(slc), Some(dlc)) = (source_location_changed, dest_location_changed) {
                if slc > dlc {
                    // the source entry has been moved more recently than the destination entry.
                    // try to move the destination entry to the new location.

                    if dest_entry.move_to(source_parent_id).is_ok() {
                        log.events.push(MergeEvent {
                            target: MergeEventTarget::Entry(id),
                            event_type: MergeEventType::LocationUpdated,
                        });
                        dest_entry.times.location_changed = Some(slc);
                    } else {
                        log.warnings.push(format!(
                            "Cannot move entry {} to group {} because the group does not exist in the destination database.",
                            id,
                            source_parent_id,
                        ));
                    }
                }
            } else {
                log.warnings.push(format!(
                    "Cannot determine which entry {} move is more recent because one of the entries does not have a location changed timestamp.",
                    id,
                ));
            }
        }

        let source_last_modification = source_entry.times.last_modification.unwrap_or_else(|| {
            log.warnings.push(format!(
                "Source entry {} did not have a last modification timestamp",
                id
            ));
            Times::epoch()
        });

        let dest_last_modification = dest_entry.times.last_modification.unwrap_or_else(|| {
            log.warnings.push(format!(
                "Destination entry {} did not have a last modification timestamp",
                id
            ));
            Times::now()
        });

        if dest_last_modification == source_last_modification {
            if !have_entry_contents_diverged(&dest_entry, &source_entry) {
                // Both sides hold the same version, but the source's history can have versions
                // the destination's lacks. A move files the current version in the history too:
                // that is not an older version, so it is left out.
                let current = dest_entry.clone();
                let mut merged_history = current.history.clone().unwrap_or_default();
                let mut added = false;
                for version in source_entry.history.iter().flat_map(|history| &history.entries) {
                    let is_known = merged_history
                        .entries
                        .iter()
                        .chain([&current])
                        .any(|known| is_same_version(dest_db, known, version));
                    if !is_known {
                        added |= insert_into_history(&mut merged_history, version, log)?;
                    }
                }
                if added {
                    #[allow(clippy::unwrap_used)] // id is guaranteed to exist in both dest and source
                    let mut dest_entry = dest_db.entry_mut(id).unwrap();
                    dest_entry.history = Some(merged_history);
                    attachment_ids.extend(dest_db.entry_attachment_ids(id));
                    dest_db.sync_attachment_refs(id, attachment_ids);
                    log.events.push(MergeEvent {
                        target: MergeEventTarget::Entry(id),
                        event_type: MergeEventType::Updated,
                    });
                }
                continue;
            }
            // Both sides changed the entry within the same second (timestamps have no finer
            // resolution), or one side changed it without updating the timestamp. There is
            // no telling which change is newer: keep the destination's, and file the
            // source's in the history below so it is not lost.
            log.warnings.push(format!(
                "Entry {} was changed on both sides at the same time {}; kept the destination's version.",
                id, dest_last_modification,
            ));
        }

        let source_history = source_entry.history.clone().unwrap_or_else(|| {
            log.warnings.push(format!("Source entry {} had no history.", id));
            History::default()
        });

        let dest_history = dest_entry.history.clone().unwrap_or_else(|| {
            log.warnings
                .push(format!("Destination entry {} had no history.", id));
            History::default()
        });

        let mut merged_history = merge_history(&dest_history, &source_history, log)?;
        let merged_location_timestamp = dest_entry
            .times
            .location_changed
            .or(source_entry.times.location_changed);

        if source_last_modification > dest_last_modification {
            // Preserve the replaced destination version in history.
            insert_into_history(&mut merged_history, &dest_entry, log)?;

            // The source entry is more recent than the destination entry. Replace dest with source.
            dest_entry.times.last_modification = source_entry.times.last_modification;
            dest_entry.times.expiry = source_entry.times.expiry;
            dest_entry.times.expires = source_entry.times.expires;
            dest_entry.fields = source_entry.fields.clone();
            dest_entry.autotype = source_entry.autotype.clone();
            dest_entry.tags = source_entry.tags.clone();
            dest_entry.custom_data = source_entry.custom_data.clone();
            dest_entry.icon = source_entry.icon.clone();
            dest_entry.foreground_color = source_entry.foreground_color.clone();
            dest_entry.background_color = source_entry.background_color.clone();
            dest_entry.override_url = source_entry.override_url.clone();
            dest_entry.quality_check = source_entry.quality_check;
            dest_entry.attachments = source_entry.attachments.clone();

            // TODO: custom_icons_id

            log.events.push(MergeEvent {
                target: MergeEventTarget::Entry(id),
                event_type: MergeEventType::Updated,
            });
        } else {
            // The destination entry is more recent. Keep it, and record the source's version in
            // history (as KeePassXC does) so concurrent edits are not lost.
            if insert_into_history(&mut merged_history, &source_entry, log)? {
                log.events.push(MergeEvent {
                    target: MergeEventTarget::Entry(id),
                    event_type: MergeEventType::Updated,
                });
            }
        }

        dest_entry.history = Some(merged_history);
        dest_entry.times.location_changed = merged_location_timestamp;

        attachment_ids.extend(dest_db.entry_attachment_ids(id));
        dest_db.sync_attachment_refs(id, attachment_ids);
    }

    attachments.drop_unused(dest_db);

    Ok(())
}

/// Whether two entry versions in `db` have the same modification time and contents.
///
/// Attachments are compared by their data: the same file can be stored under several IDs, and
/// which one an imported version gets can change each time the database is opened.
fn is_same_version(db: &Database, a: &Entry, b: &Entry) -> bool {
    // `merge_history` files versions without a time under the epoch
    let time = |entry: &Entry| entry.times.last_modification.unwrap_or_else(Times::epoch);
    if time(a) != time(b) || a.attachments.len() != b.attachments.len() {
        return false;
    }

    let data = |id: &AttachmentId| db.attachments.get(id).map(|attachment| &attachment.data);
    let same_attachments = a.attachments.iter().all(|(name, a_id)| {
        b.attachments
            .get(name)
            .is_some_and(|b_id| data(a_id) == data(b_id))
    });
    if !same_attachments {
        return false;
    }

    let mut b = b.clone();
    b.attachments = a.attachments.clone();
    !have_entry_contents_diverged(a, &b)
}

/// Insert `entry` into `history` in modification-time order unless an entry with the same
/// modification time and contents is already present (ignoring location, since a move keeps
/// the same timestamp and contents). Returns `true` if the entry was added.
fn insert_into_history(history: &mut History, entry: &Entry, log: &mut MergeLog) -> Result<bool, MergeError> {
    let already_present = history.entries.iter().any(|existing| {
        existing.times.last_modification == entry.times.last_modification
            && !have_entry_contents_diverged(existing, entry)
    });
    if already_present {
        return Ok(false);
    }

    let mut snapshot = entry.clone();
    snapshot.history = None;

    let len_before = history.entries.len();
    *history = merge_history(
        history,
        &History {
            entries: vec![snapshot],
        },
        log,
    )?;
    Ok(history.entries.len() > len_before)
}

/// Merge two histories together, returning the merged history.
fn merge_history(dest: &History, source: &History, log: &mut MergeLog) -> Result<History, MergeError> {
    let mut entries: Vec<Entry> = Vec::new();

    let mut entries_dest: Vec<Entry> = dest.entries.to_vec();
    let mut entries_source: Vec<Entry> = source.entries.to_vec();

    for e in entries_dest.iter_mut() {
        if e.times.last_modification.is_none() {
            log.warnings.push(format!(
                "Destination history entry {} did not have a last modification timestamp",
                e.id()
            ));
            e.times.last_modification = Some(Times::epoch());
        }
    }

    for e in entries_source.iter_mut() {
        if e.times.last_modification.is_none() {
            log.warnings.push(format!(
                "Source history entry {} did not have a last modification timestamp",
                e.id()
            ));
            e.times.last_modification = Some(Times::epoch());
        }
    }

    entries_dest.sort_by_key(|e| e.times.last_modification);
    entries_source.sort_by_key(|e| e.times.last_modification);

    // perform a merge of both histories, which are sorted by last modification time.
    //
    // this code has a lot of unwraps but they are all checked - entry lists are checked for
    // emptiness, and times are made not-none before sorting, so the unwraps should never panic.
    #[allow(clippy::unwrap_used)]
    loop {
        match (entries_dest.is_empty(), entries_source.is_empty()) {
            (false, false) => {
                // Both histories have entries left to process.
                let dest_entry = entries_dest.last().unwrap();
                let source_entry = entries_source.last().unwrap();

                let dest_time = dest_entry.times.last_modification.unwrap();

                let source_time = source_entry.times.last_modification.unwrap();

                if dest_time > source_time {
                    entries.push(entries_dest.pop().unwrap());
                } else if source_time > dest_time {
                    entries.push(entries_source.pop().unwrap());
                } else if have_entries_diverged(dest_entry, source_entry) {
                    log.warnings.push(format!(
                        "History entries for {} have the same modification timestamp {} but have diverged.",
                        dest_entry.id(),
                        source_time,
                    ));

                    // Both entries have the same timestamp but are different.
                    entries.push(entries_dest.pop().unwrap());
                    entries.push(entries_source.pop().unwrap());
                } else {
                    // The entries are the same, so we can just take one of them.
                    entries.push(entries_dest.pop().unwrap());
                    entries_source.pop();
                }
            }

            (true, false) => {
                // Only the source history has entries left to process - just take them all.
                entries.push(entries_source.pop().unwrap());
            }
            (false, true) => {
                // Only the destination history has entries left to process - just take them all.
                entries.push(entries_dest.pop().unwrap());
            }
            (true, true) => break,
        }
    }

    Ok(History { entries })
}

/// Merge custom icons, returning the merged history
fn merge_icons(dest_db: &mut Database, source_db: &Database, log: &mut MergeLog) -> Result<(), MergeError> {
    let dest_icons = dest_db.custom_icons.keys().cloned().collect::<HashSet<_>>();
    let source_icons = source_db.custom_icons.keys().cloned().collect::<HashSet<_>>();

    // Handle icons that exist only in source and might need to be added.
    for &id in source_icons.difference(&dest_icons) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist
        let source_icon = source_db.custom_icons.get(&id).unwrap();

        if let Some(deletion_time) = dest_db.deleted_objects.get(&id.uuid()) {
            let source_last_modification = source_icon.last_modification_time;

            if let (Some(deletion_time), Some(source_last_modification)) =
                (deletion_time, source_last_modification)
            {
                // if the icon was deleted after its last modification time in source,
                // do not re-add it
                if *deletion_time >= source_last_modification {
                    continue;
                }
            } else if deletion_time.is_some() && source_last_modification.is_none() {
                // blank last modification time in source - do not re-add the icon
                continue;
            } else if deletion_time.is_none() && source_last_modification.is_some() {
                // blank deletion time is probably older than concrete update time - re-add the icon
            } else {
                // both times are blank - do not re-add the icon
                continue;
            }
        }

        dest_db.custom_icons.insert(id, source_icon.clone());

        log.events.push(MergeEvent {
            target: MergeEventTarget::Icon(id),
            event_type: MergeEventType::Created,
        });
    }

    // Handle icons that exist only in destination. These icons might need to be deleted.
    for &id in dest_icons.difference(&source_icons) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist
        let dest_icon = dest_db.custom_icons.get(&id).unwrap();

        if let Some(deletion_time) = source_db.deleted_objects.get(&id.uuid()) {
            let dest_last_modification = dest_icon.last_modification_time;

            if let (Some(deletion_time), Some(dest_last_modification)) = (deletion_time, dest_last_modification)
            {
                // if the icon was deleted and then later modified in dest, do not delete it
                if *deletion_time < dest_last_modification {
                    continue;
                }
            }

            dest_db.custom_icons.remove(&id);
            dest_db.deleted_objects.insert(id.uuid(), *deletion_time);

            log.events.push(MergeEvent {
                target: MergeEventTarget::Icon(id),
                event_type: MergeEventType::Deleted,
            });
        }
    }

    for &id in dest_icons.intersection(&source_icons) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist in both dest and source
        let dest_icon = dest_db.custom_icons.get(&id).unwrap();

        #[allow(clippy::unwrap_used)] // id is guaranteed to exist in both dest and source
        let source_icon = source_db.custom_icons.get(&id).unwrap();

        let dest_last_modification = dest_icon.last_modification_time.unwrap_or_else(|| {
            log.warnings.push(format!(
                "Destination custom icon {} did not have a last modification timestamp",
                id
            ));
            Times::epoch()
        });

        let source_last_modification = source_icon.last_modification_time.unwrap_or_else(|| {
            log.warnings.push(format!(
                "Source custom icon {} did not have a last modification timestamp",
                id
            ));
            Times::epoch()
        });

        if dest_last_modification == source_last_modification {
            if dest_icon != source_icon {
                log.warnings.push(format!(
                    "Custom icons with UUID {} have the same modification time but have diverged.",
                    id,
                ));
            }
            continue;
        }

        if dest_last_modification > source_last_modification {
            // The destination icon is more recent than the source icon. Nothing to do.
            continue;
        }

        // The source icon is more recent than the destination icon. Update dest with source.
        dest_db.custom_icons.insert(id, source_icon.clone());

        log.events.push(MergeEvent {
            target: MergeEventTarget::Icon(id),
            event_type: MergeEventType::Updated,
        });
    }

    Ok(())
}

/// Merge the database metadata from `source` into `dest`.
///
/// Every value that has its own change timestamp is taken from `source` when that timestamp is
/// newer. The color only has the settings timestamp. Custom data items are merged one by one, by
/// their own modification times where available. Custom icons are handled by `merge_icons`.
fn merge_meta(dest_db: &mut Database, source_db: &Database, log: &mut MergeLog) {
    let source = &source_db.meta;
    let mut updated = Vec::new();

    let dest = &mut dest_db.meta;
    let source_settings_newer = source.settings_changed > dest.settings_changed;

    if source_settings_newer {
        if dest.color != source.color {
            dest.color = source.color.clone();
            updated.push(MetaField::Color);
        }
        dest.settings_changed = source.settings_changed;
    }

    if source.database_name_changed > dest.database_name_changed {
        if dest.database_name != source.database_name {
            dest.database_name = source.database_name.clone();
            updated.push(MetaField::DatabaseName);
        }
        dest.database_name_changed = source.database_name_changed;
    }

    if source.database_description_changed > dest.database_description_changed {
        if dest.database_description != source.database_description {
            dest.database_description = source.database_description.clone();
            updated.push(MetaField::DatabaseDescription);
        }
        dest.database_description_changed = source.database_description_changed;
    }

    if source.default_username_changed > dest.default_username_changed {
        if dest.default_username != source.default_username {
            dest.default_username = source.default_username.clone();
            updated.push(MetaField::DefaultUsername);
        }
        dest.default_username_changed = source.default_username_changed;
    }

    // Only point at a group that exists after the merge, preferring the newer side's choice.
    let dest_groups = &dest_db.groups;
    let pick_group = |preferred: Option<Uuid>, alternative: Option<Uuid>| {
        let exists =
            |uuid: Option<Uuid>| uuid.is_some_and(|uuid| dest_groups.contains_key(&GroupId::from_uuid(uuid)));
        if !exists(preferred) && exists(alternative) {
            alternative
        } else {
            preferred
        }
    };

    let dest = &mut dest_db.meta;

    if source.recyclebin_changed > dest.recyclebin_changed {
        let recyclebin_uuid = pick_group(source.recyclebin_uuid, dest.recyclebin_uuid);
        if dest.recyclebin_uuid != recyclebin_uuid || dest.recyclebin_enabled != source.recyclebin_enabled {
            dest.recyclebin_uuid = recyclebin_uuid;
            dest.recyclebin_enabled = source.recyclebin_enabled;
            updated.push(MetaField::RecycleBin);
        }
        dest.recyclebin_changed = source.recyclebin_changed;
    }

    if source.entry_templates_group_changed > dest.entry_templates_group_changed {
        let entry_templates_group = pick_group(source.entry_templates_group, dest.entry_templates_group);
        if dest.entry_templates_group != entry_templates_group {
            dest.entry_templates_group = entry_templates_group;
            updated.push(MetaField::EntryTemplatesGroup);
        }
        dest.entry_templates_group_changed = source.entry_templates_group_changed;
    }

    let mut keys: Vec<&String> = source.custom_data.keys().collect();
    keys.sort();
    for key in keys {
        #[allow(clippy::unwrap_used)] // key was taken from source.custom_data
        let source_item = source.custom_data.get(key).unwrap();

        let take_source = match dest.custom_data.get(key) {
            None => true,
            Some(dest_item) if dest_item == source_item => false,
            Some(dest_item) => match (
                dest_item.last_modification_time,
                source_item.last_modification_time,
            ) {
                (Some(dest_time), Some(source_time)) => source_time > dest_time,
                // a destination item with a timestamp was written by a newer program - keep it
                (Some(_), None) => false,
                (None, Some(_)) => true,
                (None, None) => source_settings_newer,
            },
        };

        if take_source {
            dest.custom_data.insert(key.clone(), source_item.clone());
            updated.push(MetaField::CustomData(key.clone()));
        }
    }

    log.events.extend(updated.into_iter().map(|field| MergeEvent {
        target: MergeEventTarget::Meta(field),
        event_type: MergeEventType::Updated,
    }));
}

/// Merge the records of deleted objects from `source` into `dest`.
///
/// This runs after everything else was merged. Records are kept for objects that are not in the
/// merged database, so that a later merge with a third copy still knows about the deletion. For an
/// object deleted on both sides, the earlier deletion time is kept, like KeePassXC does. Records for
/// objects that are still in the merged database, because they were changed after being deleted,
/// are dropped.
fn merge_deleted_objects(dest_db: &mut Database, source_db: &Database, log: &mut MergeLog) {
    let present: HashSet<Uuid> = dest_db
        .entries
        .keys()
        .map(|id| id.uuid())
        .chain(dest_db.groups.keys().map(|id| id.uuid()))
        .chain(dest_db.custom_icons.keys().map(|id| id.uuid()))
        .collect();

    let mut dropped: Vec<Uuid> = dest_db
        .deleted_objects
        .keys()
        .filter(|uuid| present.contains(uuid))
        .copied()
        .collect();
    dropped.sort();
    for uuid in dropped {
        dest_db.deleted_objects.remove(&uuid);
        log.events.push(MergeEvent {
            target: MergeEventTarget::DeletedObject(uuid),
            event_type: MergeEventType::Deleted,
        });
    }

    let mut uuids: Vec<&Uuid> = source_db.deleted_objects.keys().collect();
    uuids.sort();
    for uuid in uuids {
        if present.contains(uuid) {
            continue;
        }

        #[allow(clippy::unwrap_used)] // uuid was taken from source_db.deleted_objects
        let source_time = *source_db.deleted_objects.get(uuid).unwrap();

        let event_type = match dest_db.deleted_objects.get(uuid) {
            None => MergeEventType::Created,
            Some(dest_time) if is_earlier(source_time, *dest_time) => MergeEventType::Updated,
            Some(_) => continue,
        };

        dest_db.deleted_objects.insert(*uuid, source_time);
        log.events.push(MergeEvent {
            target: MergeEventTarget::DeletedObject(*uuid),
            event_type,
        });
    }
}

/// Whether deletion time `a` is known and earlier than `b`, or `b` is unknown.
fn is_earlier(a: Option<DateTime>, b: Option<DateTime>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a < b,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

fn have_groups_diverged(a: &Group, b: &Group) -> bool {
    let new_times = Times::default();

    let mut a = a.clone();
    a.times = new_times.clone();
    a.entries.clear();
    a.groups.clear();
    a.parent = None;

    let mut b = b.clone();
    b.times = new_times.clone();
    b.entries.clear();
    b.groups.clear();
    b.parent = None;

    !a.eq(&b)
}

/// Check if two entries are dissimilar, ignoring their timestamps.
fn have_entries_diverged(a: &Entry, b: &Entry) -> bool {
    let new_times = Times::default();

    let mut a = a.clone();
    a.times = new_times.clone();
    a.history = None;

    let mut b = b.clone();
    b.times = new_times.clone();
    b.history = None;

    !a.eq(&b)
}

/// Check if two entries hold different contents, ignoring their timestamps and location.
fn have_entry_contents_diverged(a: &Entry, b: &Entry) -> bool {
    let mut b = b.clone();
    b.parent = a.parent;
    b.previous_parent_group = a.previous_parent_group;
    have_entries_diverged(a, &b)
}

#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
#[cfg(test)]
mod merge_tests {
    use std::collections::BTreeMap;

    use jiff::civil::DateTime;

    use uuid::{uuid, Uuid};

    use super::{MergeError, MergeEventTarget, MergeEventType, MergeLog, MetaField};
    use crate::db::{fields, CustomDataItem, CustomDataValue, EntryId, GroupId, History, Times};
    use crate::Database;

    const ROOT_GROUP_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000001"));
    const GROUP1_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000002"));
    const GROUP2_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000003"));
    const SUBGROUP1_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000004"));
    const SUBGROUP2_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000005"));
    const ENTRY1_ID: EntryId = EntryId::from_uuid(uuid!("00000000-0000-0000-0000-000000000006"));
    const ENTRY2_ID: EntryId = EntryId::from_uuid(uuid!("00000000-0000-0000-0000-000000000007"));

    /// Build up an example database for testing
    ///
    /// The database structure is as follows:
    ///
    /// root (ROOT_GROUP_ID)
    /// ├── entry1 (ENTRY1_ID)
    /// ├── group1 (GROUP1_ID)
    /// │   └── subgroup1 (SUBGROUP1_ID)
    /// │       └── entry2 (ENTRY2_ID)
    /// └── group2 (GROUP2_ID)
    ///    └── subgroup2 (SUBGROUP2_ID)
    ///
    fn create_test_database() -> Database {
        let mut db = Database::new_with_root_id(ROOT_GROUP_ID);

        // build up root -> group1 -> subgroup1 -> entry2
        db.root_mut()
            .add_group_with_id(GROUP1_ID)
            .unwrap()
            .edit(|g| g.name = "group1".to_string())
            .add_group_with_id(SUBGROUP1_ID)
            .unwrap()
            .edit(|sg| sg.name = "subgroup1".to_string())
            .add_entry_with_id(ENTRY2_ID)
            .unwrap()
            .edit(|e| e.set_unprotected("Title", "entry2"));

        // build up root -> group2 -> subgroup2
        db.root_mut()
            .add_group_with_id(GROUP2_ID)
            .unwrap()
            .edit(|g| g.name = "group2".to_string())
            .add_group_with_id(SUBGROUP2_ID)
            .unwrap()
            .edit(|sg| sg.name = "subgroup2".to_string());

        // Placing the first entry in the root group
        db.root_mut()
            .add_entry_with_id(ENTRY1_ID)
            .unwrap()
            .edit(|e| e.set_unprotected("Title", "entry1"));

        db
    }

    /// sleep for 1 second to ensure different timestamps
    fn sleep() {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }

    fn assert_history_ordered(history: &History) {
        let mut last_modification_time: Option<&DateTime> = None;
        for entry in &history.entries {
            if last_modification_time.is_none() {
                last_modification_time = entry.times.last_modification.as_ref();
            }

            if let Some(entry_modification_time) = entry.times.last_modification.as_ref() {
                if last_modification_time.unwrap() < entry_modification_time {
                    panic!(
                        "History entries are not ordered by last modification time: {:?} came after {:?}",
                        last_modification_time, entry_modification_time
                    );
                }
                last_modification_time = Some(entry_modification_time);
            }
        }
    }

    /// Test that merging a database with itself results in no changes.
    #[test]
    fn test_idempotence() {
        let mut destination_db = create_test_database();
        let source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);
        assert_eq!(destination_db.root().entries().count(), 1);
        assert_eq!(destination_db.root().groups().count(), 2);

        assert_eq!(destination_db.entries.len(), entry_count_before);
        assert_eq!(destination_db.groups.len(), group_count_before);

        // The two groups should be exactly the same after merging, since
        // nothing was performed during the merge.
        assert_eq!(destination_db, source_db);

        sleep();

        // Now modify an entry in the destination database, and merge again.
        destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected("Title", "entry1_updated"));

        // Merging should ignore the change, since destination is more recent.
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);
        let destination_db_just_after_merge = destination_db.clone();

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        // Merging twice in a row, even if the first merge updated the destination group,
        // should not create more changes.
        assert_eq!(destination_db_just_after_merge, destination_db);
    }

    /// Test that a new entry in source is added to destination when merging.
    #[test]
    fn test_add_new_entry() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // create a new entry in source_db and retain its id
        let new_entry_id = source_db
            .root_mut()
            .add_entry()
            .edit_tracking(|e| e.set_unprotected("Title", "new_entry"))
            .id();

        // merge source_db into destination_db -- this should add the new entry
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before + 1);
        assert_eq!(group_count_after, group_count_before);

        let root_entries_count = destination_db.root().entries().count();
        assert_eq!(root_entries_count, 2);

        let new_entry = destination_db
            .entry(new_entry_id)
            .expect("New entry should exist");
        assert_eq!(new_entry.get(fields::TITLE), Some("new_entry"));

        // Merging the same group again should not create a duplicate entry.
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before + 1);
        assert_eq!(group_count_after, group_count_before);

        let root_entries_count = destination_db.root().entries().count();
        assert_eq!(root_entries_count, 2);
    }

    /// Test that an entry that is marked as deleted in the destination database is not re-added
    /// when merging from source
    #[test]
    fn test_deleted_entry_in_destination() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // add a new entry in source_db that will be marked as deleted in destination_db
        let deleted_entry_id = source_db
            .root_mut()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "deleted_entry");
            })
            .id();

        // mark the entry as deleted in destination_db
        destination_db
            .deleted_objects
            .insert(deleted_entry_id.uuid(), Some(Times::now()));

        // merge source_db into destination_db -- the entry should not be added
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.entry(deleted_entry_id).is_none());
    }

    /// Test that an entry that is updated and moved to a group in source but that group is deleted
    /// later in dest should cause the group to be re-added and the entry to be moved there.
    #[test]
    fn test_updated_entry_under_deleted_group() {
        let mut destination_db = create_test_database();

        let modified_entry_id = destination_db
            .root_mut()
            .add_entry()
            .edit(|e| e.set_unprotected("Title", "original_title"))
            .id();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        let mut source_db = destination_db.clone();

        sleep();

        // perform the update of the entry in source_db and move it to the group that will be
        // deleted
        source_db
            .entry_mut(modified_entry_id)
            .unwrap()
            .track_changes()
            .edit(|e| {
                e.set_unprotected("Title", "modified_title");
            })
            .move_to(deleted_group_id)
            .unwrap();

        sleep();

        // delete the group in destination_db
        destination_db.group_mut(deleted_group_id).unwrap().remove();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the group should be re-added and the entry moved there
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 3); // recreate group, move entry, update entry

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before + 1);

        assert!(destination_db.group(deleted_group_id).is_some());
        assert!(destination_db.entry(modified_entry_id).is_some());
    }

    /// Test that a group that is marked as deleted in the destination database is not re-added
    /// when merging from source
    #[test]
    fn test_deleted_group_in_destination() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // add a new group in source_db
        let deleted_group_id = source_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        // mark the group as deleted in destination_db
        destination_db
            .deleted_objects
            .insert(deleted_group_id.uuid(), Some(Times::now()));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(deleted_group_id).is_none());
    }

    /// Test that an entry that is marked as deleted in the source database is deleted from destination
    #[test]
    fn test_deleted_entry_in_source() {
        let mut destination_db = create_test_database();

        let deleted_entry_id = destination_db
            .root_mut()
            .add_entry()
            .edit_tracking(|e| e.set_unprotected("Title", "deleted_entry"))
            .id();

        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // mark the entry as deleted in source_db
        source_db
            .entry_mut(deleted_entry_id)
            .unwrap()
            .track_changes()
            .remove();

        // perform the merge - the entry should be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        // verify that the entry was deleted
        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before - 1);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.entry(deleted_entry_id).is_none());
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_entry_id.uuid()));
    }

    /// Test that a group that is marked as deleted in the source database is deleted from destination
    #[test]
    fn test_deleted_group_in_source() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // mark the entry as deleted in source_db
        source_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        // perform the merge - the entry should be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        // verify that the entry was deleted
        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before - 1);

        assert!(destination_db.group(deleted_group_id).is_none());
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
    }

    /// Test that an entry that is marked as deleted in the source database but modified in
    /// destination is not deleted
    #[test]
    fn test_deleted_entry_in_source_modified_in_destination() {
        let mut destination_db = create_test_database();

        let deleted_entry_id = destination_db
            .root_mut()
            .add_entry()
            .edit_tracking(|e| e.set_unprotected("Title", "deleted_entry"))
            .id();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let mut source_db = destination_db.clone();

        // mark the entry as deleted in source_db
        source_db
            .entry_mut(deleted_entry_id)
            .unwrap()
            .track_changes()
            .remove();

        sleep();

        // modify the entry in destination_db
        destination_db
            .entry_mut(deleted_entry_id)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected("Title", "modified_in_destination"));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.entry(deleted_entry_id).is_some());
        assert!(!destination_db
            .deleted_objects
            .contains_key(&deleted_entry_id.uuid()));
    }

    /// Test that a group subtree that is marked as deleted in the source database is deleted from
    /// destination
    #[test]
    fn test_group_subtree_deletion() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| {
                g.name = "deleted_group".to_string();
            })
            .id();

        let deleted_subgroup_id = destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .add_group()
            .edit(|g| {
                g.name = "deleted_subgroup".to_string();
            })
            .id();

        let deleted_entry_id = destination_db
            .group_mut(deleted_subgroup_id)
            .unwrap()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "deleted_entry");
            })
            .id();

        let mut source_db = destination_db.clone();

        // mark the entire group subtree as deleted in source_db
        source_db
            .root_mut()
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the entire subtree should be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 3);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before - 1);
        assert_eq!(group_count_after, group_count_before - 2);

        assert!(destination_db.entry(deleted_entry_id).is_none());
        assert!(destination_db.group(deleted_subgroup_id).is_none());
        assert!(destination_db.group(deleted_group_id).is_none());

        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_entry_id.uuid()));
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_subgroup_id.uuid()));
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
    }

    /// Test that a tree that was deleted in source, but contains a group that is newer in
    /// destination is only partially deleted.
    #[test]
    fn test_group_subtree_partial_deletion() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| {
                g.name = "deleted_group".to_string();
            })
            .id();

        let deleted_subgroup_id = destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .add_group()
            .edit(|g| {
                g.name = "deleted_subgroup".to_string();
            })
            .id();

        let deleted_entry_id = destination_db
            .group_mut(deleted_subgroup_id)
            .unwrap()
            .add_entry()
            .edit(|e| {
                e.set_unprotected("Title", "deleted_entry");
            })
            .id();

        let mut source_db = destination_db.clone();

        sleep();

        // mark the entire group subtree as deleted in source_db
        source_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        sleep();

        // modify the deleted subgroup in destination_db to be newer than the deletion time
        destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .edit(|g| {
                g.notes = Some("modified in destination".to_string());
            });

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the entry and subgroup should be deleted, but the group should
        // remain
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 2);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before - 1);
        assert_eq!(group_count_after, group_count_before - 1);

        assert!(destination_db.entry(deleted_entry_id).is_none());
        assert!(destination_db.group(deleted_subgroup_id).is_none());
        assert!(destination_db.group(deleted_group_id).is_some());

        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_entry_id.uuid()));
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_subgroup_id.uuid()));
        assert!(!destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
    }

    /// Test that a group that is marked as deleted in the source database but modified in
    /// destination is not deleted
    #[test]
    fn test_deleted_group_in_source_modified_in_destination() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        let mut source_db = destination_db.clone();

        // mark the group as deleted in source_db
        source_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        sleep();

        // modify the group in destination_db
        destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .edit(|g| g.notes = Some("modified_in_destination".to_string()));

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the group should not be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(deleted_group_id).is_some());

        assert!(!destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
    }

    /// Test that a group that is marked as deleted in the source database but has new entries
    /// added in destination is not deleted
    #[test]
    fn test_deleted_group_has_new_entries() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        let mut source_db = destination_db.clone();

        // mark the group as deleted in source_db
        source_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        sleep();

        // add a new entry to the deleted group in destination_db
        let new_entry_id = destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "new_entry_in_deleted_group");
            })
            .id();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the group should not be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(deleted_group_id).is_some());
        assert!(destination_db.entry(new_entry_id).is_some());

        assert!(!destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
        assert!(!destination_db.deleted_objects.contains_key(&new_entry_id.uuid()));
    }

    /// Test that a new entry in a non-root group in source is added to destination when merging.
    #[test]
    fn test_add_new_non_root_entry() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let new_entry_id = source_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "new_entry");
            })
            .id();

        // perform the merge - this should add the new entry
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before + 1);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.entry(new_entry_id).is_some());
    }

    // Test that a new entry in source under a new group/subgroup is added to destination when
    // merging.
    #[test]
    fn test_add_new_entry_new_group() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let new_group_id = source_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "new_group".to_string())
            .id();

        let new_subgroup_id = source_db
            .group_mut(new_group_id)
            .unwrap()
            .add_group()
            .edit(|g| g.name = "new_subgroup".to_string())
            .id();

        let new_entry_id = source_db
            .group_mut(new_subgroup_id)
            .unwrap()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "new_entry");
            })
            .id();

        // perform the merge - this should add the new entry along with the new group and subgroup
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 3);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before + 1);
        assert_eq!(group_count_after, group_count_before + 2);

        assert!(destination_db.group(new_group_id).is_some());
        assert!(destination_db.group(new_subgroup_id).is_some());
        assert!(destination_db.entry(new_entry_id).is_some());
    }

    /// Test that an entry is relocated from one group to another in source and the relocation
    /// is reflected in destination when merging.
    #[test]
    fn test_entry_relocation_existing_group() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // before
        // root (ROOT_GROUP_ID)
        // ├── entry1 (ENTRY1_ID)
        // ├── group1 (GROUP1_ID)
        // │   └── subgroup1 (SUBGROUP1_ID)
        // │       └── entry2 (ENTRY2_ID)   <-- this entry
        // └── group2 (GROUP2_ID)
        //    └── subgroup2 (SUBGROUP2_ID)
        //
        // after
        // root (ROOT_GROUP_ID)
        // ├── entry1 (ENTRY1_ID)
        // ├── group1 (GROUP1_ID)
        // │   └── subgroup1 (SUBGROUP1_ID)
        // └── group2 (GROUP2_ID)
        //     ├── entry2 (ENTRY2_ID)   <-- moved here
        //     └── subgroup2 (SUBGROUP2_ID)
        //
        source_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = source_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should relocate the entry in destination_db
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(group_count_after, group_count_before);
        assert_eq!(entry_count_after, entry_count_before);

        assert!(destination_db.entry(ENTRY2_ID).is_some());

        let entry = destination_db.entry(ENTRY2_ID).unwrap();
        assert_eq!(entry.parent().id(), GROUP2_ID);
        assert_eq!(entry.times.location_changed, Some(location_changed_timestamp));
    }

    /// Test that an entry is relocated in source and modified in both source and destination
    /// and the correct content is kept after merging.
    #[test]
    fn test_entry_relocation_and_update() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // perform first edit of entry in source
        source_db.entry_mut(ENTRY2_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry2_modified_in_source");
        });

        // relocate entry in source
        source_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = source_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        sleep();

        // perform second edit of entry in destination
        destination_db.entry_mut(ENTRY2_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry2_modified_in_destination");
        });

        let entry_modified_timestamp = destination_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // perform the merge - this should relocate the entry in destination_db and keep the
        // content from destination_db since it was modified later
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(group_count_after, group_count_before);
        assert_eq!(entry_count_after, entry_count_before);

        // check that move occurred
        assert!(destination_db.entry(ENTRY2_ID).is_some());
        let entry = destination_db.entry(ENTRY2_ID).unwrap();
        assert_eq!(entry.parent().id(), GROUP2_ID);
        assert_eq!(entry.times.location_changed, Some(location_changed_timestamp));

        // check that content from destination is kept
        assert_eq!(entry.get(fields::TITLE), Some("entry2_modified_in_destination"));
        assert_eq!(entry.times.last_modification, Some(entry_modified_timestamp));

        // and the source's edit is in the history
        let history = entry.history.clone().unwrap();
        assert_history_ordered(&history);
        assert_eq!(
            history.entries[0].get(fields::TITLE),
            Some("entry2_modified_in_source")
        );
    }

    /// Test that if an entry is moved in source and modified in destination, the entry stays
    /// in the new location and gets the modifications.
    #[test]
    fn test_entry_relocation_in_destination_and_update() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // edit entry in source
        source_db.entry_mut(ENTRY2_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::TITLE, "entry2_modified_in_source");
        });

        let entry_modified_timestamp = source_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // relocate entry in destination
        destination_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = destination_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should keep the location from destination and the content from
        // source
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(group_count_after, group_count_before);
        assert_eq!(entry_count_after, entry_count_before);

        // check that move occurred
        assert!(destination_db.entry(ENTRY2_ID).is_some());

        let entry = destination_db.entry(ENTRY2_ID).unwrap();
        assert_eq!(entry.parent().id(), GROUP2_ID);
        assert_eq!(entry.times.location_changed, Some(location_changed_timestamp));

        // check that content from source is kept
        assert_eq!(entry.get(fields::TITLE), Some("entry2_modified_in_source"));
        assert_eq!(entry.times.last_modification, Some(entry_modified_timestamp));
    }

    /// Test that an entry can be relocated into a newly created group
    #[test]
    fn test_entry_relocation_new_group() {
        let mut destination_db = create_test_database();

        let new_entry_id = destination_db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected("Title", "new_entry");
            })
            .id();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let mut source_db = destination_db.clone();

        let new_group_id = source_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "new_group".to_string())
            .id();

        sleep();

        // modify the entry in source
        source_db.entry_mut(new_entry_id).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "new_entry_modified_in_source");
        });

        // relocate the entry to the new group in source
        source_db
            .entry_mut(new_entry_id)
            .unwrap()
            .track_changes()
            .move_to(new_group_id)
            .expect("move successful");

        // perform the merge - this should create the new group and update and relocate the entry there
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 3);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before + 1);

        assert!(destination_db.entry(new_entry_id).is_some());
        let entry = destination_db.entry(new_entry_id).unwrap();
        assert_eq!(entry.parent().id(), new_group_id);
        assert_eq!(entry.get(fields::TITLE), Some("new_entry_modified_in_source"));
    }

    /// Test that a group relocation in source is reflected in destination when merging.
    #[test]
    fn test_group_relocation() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // before
        // root (ROOT_GROUP_ID)
        // ├── entry1 (ENTRY1_ID)
        // ├── group1 (GROUP1_ID)
        // │   └── subgroup1 (SUBGROUP1_ID) <-- this group
        // │       └── entry2 (ENTRY2_ID)
        // └── group2 (GROUP2_ID)
        //    └── subgroup2 (SUBGROUP2_ID)
        //
        // after
        // root (ROOT_GROUP_ID)
        // ├── entry1 (ENTRY1_ID)
        // ├── group1 (GROUP1_ID)
        // └── group2 (GROUP2_ID)
        //    └── subgroup2 (SUBGROUP2_ID)
        //        └── subgroup1 (SUBGROUP1_ID) <-- moved here
        //            └── entry2 (ENTRY2_ID)

        source_db
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should relocate the group in destination_db
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());
        assert!(destination_db.entry(ENTRY2_ID).is_some());

        let group = destination_db.group(SUBGROUP1_ID).unwrap();
        assert_eq!(group.parent().unwrap().id(), GROUP2_ID);
        assert_eq!(group.times.location_changed, Some(location_changed_timestamp));
    }

    /// Test that an entry updated in destination is not touched when merging.
    #[test]
    fn test_update_in_destination_no_conflict() {
        let mut destination_db = create_test_database();
        let source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // update entry in destination
        destination_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated");
        });

        // perform the merge - this should not change anything since source is older
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        // check that history is preserved
        let merged_history = destination_db.entry(ENTRY1_ID).unwrap().history.clone().unwrap();
        assert_history_ordered(&merged_history);
        assert_eq!(merged_history.entries.len(), 1);

        // check that we can find the old version of the entry
        let merged_entry = &merged_history.entries[0];
        assert_eq!(merged_entry.get(fields::TITLE), Some("entry1"));

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert_eq!(
            destination_db.entry(ENTRY1_ID).unwrap().get(fields::TITLE),
            Some("entry1_updated")
        );
    }

    /// Test that an entry updated in source is merged into destination when merging.
    #[test]
    fn test_update_in_source_no_conflict() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // update entry in source
        source_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated");
        });

        // perform the merge - this should update the entry in destination_db
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        // check that history is preserved
        let merged_history = destination_db.entry(ENTRY1_ID).unwrap().history.clone().unwrap();
        assert_history_ordered(&merged_history);
        assert_eq!(merged_history.entries.len(), 1);

        // check that we can find the old version of the entry
        let merged_entry = &merged_history.entries[0];
        assert_eq!(merged_entry.get(fields::TITLE), Some("entry1"));

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        // check that the entry was updated
        assert_eq!(
            destination_db.entry(ENTRY1_ID).unwrap().get(fields::TITLE),
            Some("entry1_updated")
        );
    }

    /// Test that an entry updated in both source and destination is merged correctly.
    #[test]
    fn test_update_with_conflicts() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // update entry in destination
        destination_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated_from_destination");
        });

        sleep();

        // update entry in source
        source_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated_from_source");
        });

        // perform the merge - this should merge the changes from both databases, keeping the newer
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        // check that the entry was updated with the source change (newer)
        let entry = destination_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("entry1_updated_from_source"));

        // check that history is preserved and contains both older versions
        let merged_history = entry.history.clone().unwrap();
        assert_history_ordered(&merged_history);
        assert_eq!(merged_history.entries.len(), 2);
        assert_eq!(
            merged_history.entries[0].get(fields::TITLE),
            Some("entry1_updated_from_destination")
        );
        assert_eq!(merged_history.entries[1].get(fields::TITLE), Some("entry1"));

        // Merging again should not result in any additional change.
        let merge_result = destination_db.merge(&destination_db.clone()).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);
    }

    /// Test that when both sides changed an entry and the destination's change is newer, the
    /// source's change is kept in the entry's history rather than lost.
    #[test]
    fn test_update_with_conflicts_destination_newer() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        sleep();

        // update entry in source
        source_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated_from_source");
        });

        sleep();

        // update entry in destination
        destination_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated_from_destination");
        });

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        // the newer destination change stays current
        let entry = destination_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("entry1_updated_from_destination"));

        // and the source change is kept in the history, next to the original
        let merged_history = entry.history.clone().unwrap();
        assert_history_ordered(&merged_history);
        assert_eq!(merged_history.entries.len(), 2);
        assert_eq!(
            merged_history.entries[0].get(fields::TITLE),
            Some("entry1_updated_from_source")
        );
        assert_eq!(merged_history.entries[1].get(fields::TITLE), Some("entry1"));

        // Merging the same source again should not result in any additional change.
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        // Merging back the other way converges on the same entry.
        let merge_result = source_db.merge(&destination_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        let entry = source_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("entry1_updated_from_destination"));
        assert_eq!(entry.history.clone().unwrap().entries.len(), 2);
    }

    /// Test that a group updated in source is merged into destination when merging.
    /// Test that a group's tags and expiry, and an entry's expiry, come over from a newer
    /// source, and a new group arrives with its tags.
    #[test]
    fn test_tags_and_expiry_from_source() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        sleep();

        let expiry = Times::now();
        source_db.group_mut(GROUP1_ID).unwrap().edit_tracking(|g| {
            g.tags = vec!["important".to_string()];
            g.times.expiry = expiry;
            g.times.expires = Some(true);
        });
        source_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.times.expiry = expiry;
            e.times.expires = Some(true);
            e.times.last_modification = Some(Times::now());
        });
        source_db
            .group_mut(GROUP2_ID)
            .unwrap()
            .add_group()
            .edit_tracking(|g| {
                g.name = "tagged".to_string();
                g.tags = vec!["new".to_string()];
            });

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);

        let group = destination_db.group(GROUP1_ID).unwrap();
        assert_eq!(group.tags, vec!["important".to_string()]);
        assert_eq!(group.times.expiry, expiry);
        assert_eq!(group.times.expires, Some(true));

        let entry = destination_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.times.expiry, expiry);
        assert_eq!(entry.times.expires, Some(true));

        let tagged = destination_db
            .iter_all_groups()
            .find(|g| g.name == "tagged")
            .unwrap();
        assert_eq!(tagged.tags, vec!["new".to_string()]);
    }

    #[test]
    fn test_group_update_in_source() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        source_db.group_mut(SUBGROUP1_ID).unwrap().edit_tracking(|g| {
            g.name = "subgroup1_updated_name".to_string();
        });

        let modification_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // perform the merge - this should update the group in destination
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());

        assert_eq!(
            destination_db.group(SUBGROUP1_ID).unwrap().name,
            "subgroup1_updated_name"
        );
        assert_eq!(
            destination_db
                .group(SUBGROUP1_ID)
                .unwrap()
                .times
                .last_modification,
            Some(modification_timestamp)
        );
    }

    /// Test that a group updated in destination is not changed when merging.
    #[test]
    fn test_group_update_in_destination() {
        let mut destination_db = create_test_database();
        let source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        destination_db
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .edit_tracking(|g| {
                g.name = "subgroup1_updated_name".to_string();
            });

        let last_modification = destination_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // perform the merge - this should not change anything since source is older
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());
        assert_eq!(
            destination_db.group(SUBGROUP1_ID).unwrap().name,
            "subgroup1_updated_name"
        );

        assert_eq!(
            destination_db
                .group(SUBGROUP1_ID)
                .unwrap()
                .times
                .last_modification,
            Some(last_modification)
        );
    }

    /// Test that a group updated in source and relocated is merged correctly.
    #[test]
    fn test_group_update_and_relocation() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        source_db
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .track_changes()
            .edit(|g| {
                g.name = "subgroup1_updated_name".to_string();
            })
            .move_to(GROUP2_ID)
            .expect("move successful");

        let modification_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        let location_changed_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should update and relocate the group in destination
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 2);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());
        let group = destination_db.group(SUBGROUP1_ID).unwrap();
        assert_eq!(group.name, "subgroup1_updated_name");
        assert_eq!(group.parent().unwrap().id(), GROUP2_ID);
        assert_eq!(group.times.last_modification, Some(modification_timestamp));
        assert_eq!(group.times.location_changed, Some(location_changed_timestamp));
    }

    /// Test that a group updated in source and relocated in destionation is merged correctly.
    #[test]
    fn test_group_update_in_destination_and_relocation_in_source() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // rename group in source
        source_db.group_mut(SUBGROUP1_ID).unwrap().edit_tracking(|g| {
            g.name = "subgroup1_updated_name".to_string();
        });

        let modification_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // relocate group in destination
        destination_db
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = destination_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should update the group name from source and keep the new
        // location from destination
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());
        let group = destination_db.group(SUBGROUP1_ID).unwrap();
        assert_eq!(group.name, "subgroup1_updated_name");
        assert_eq!(group.parent().unwrap().id(), GROUP2_ID);
        assert_eq!(group.times.last_modification, Some(modification_timestamp));
        assert_eq!(group.times.location_changed, Some(location_changed_timestamp));
    }

    #[test]
    fn test_merge_untracked_group_history() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        // this is an invalid edit as the last modified timestamp of the group is not updated
        source_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .edit(|g| {
                g.name = "group1_updated_name".to_string();
            })
            .move_to(GROUP2_ID)
            .expect("move successful");

        assert_eq!(
            destination_db.group(GROUP1_ID).unwrap().times,
            source_db.group(GROUP1_ID).unwrap().times
        );

        // the edit in source_db is not tracked and has the same timestamp as the group in
        // destination_db, so there is no telling which is newer: the destination's is kept
        let mut merged_db = destination_db.clone();
        let merge_result = merged_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 1);
        assert_eq!(merge_result.events.len(), 0);
        assert_eq!(merged_db.group(GROUP1_ID).unwrap().name, "group1");

        // remove the timestamps to test warnings
        destination_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .times
            .last_modification = None;
        destination_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .times
            .location_changed = None;
        source_db.group_mut(GROUP1_ID).unwrap().times.last_modification = None;
        source_db.group_mut(GROUP1_ID).unwrap().times.location_changed = None;

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 3);
        assert_eq!(merge_result.events.len(), 0);
    }

    #[test]
    fn test_merge_untracked_entry_history() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        // this is an invalid edit as the last modified timestamp of the entry is not updated
        source_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit(|e| {
                e.set_unprotected("Title", "entry1_updated_title");
            })
            .move_to(GROUP2_ID)
            .expect("move successful");

        assert_eq!(
            destination_db.entry(ENTRY1_ID).unwrap().times,
            source_db.entry(ENTRY1_ID).unwrap().times
        );

        // the edit in source_db is not tracked and has the same timestamp as the entry in
        // destination_db, so there is no telling which is newer: the destination's is kept and
        // the source's is filed in the history
        let mut merged_db = destination_db.clone();
        let merge_result = merged_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 1);
        assert_eq!(merge_result.events.len(), 1);
        let entry = merged_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("entry1"));
        let history = entry.history.clone().unwrap();
        assert_eq!(
            history.entries[0].get(fields::TITLE),
            Some("entry1_updated_title")
        );

        // merging the same source again changes nothing more
        let merge_result = merged_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.events.len(), 0);

        // remove the timestamps to test warnings
        destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .times
            .last_modification = None;
        destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .times
            .location_changed = None;
        source_db.entry_mut(ENTRY1_ID).unwrap().times.last_modification = None;
        source_db.entry_mut(ENTRY1_ID).unwrap().times.location_changed = None;

        // the destination counts as newer, so the source's untimed edit is filed in the history
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 4);
        assert_eq!(merge_result.events.len(), 1);
        let history = destination_db.entry(ENTRY1_ID).unwrap().history.clone().unwrap();
        assert_eq!(
            history.entries[0].get(fields::TITLE),
            Some("entry1_updated_title")
        );
    }

    #[test]
    fn test_icon_added_in_source() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        sleep();

        // add a new icon in source
        let new_icon_id = {
            let mut source_entry = source_db.entry_mut(ENTRY1_ID).unwrap();
            let mut source_track = source_entry.track_changes();
            let new_icon_id = source_track.set_icon_custom_new(vec![1, 2, 3, 4]).id();

            new_icon_id
        };

        // perform the merge - this should add the new icon to destination and update the entry's icon reference
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 2);

        assert!(destination_db.custom_icon(new_icon_id).is_some());
    }

    #[test]
    fn test_icon_updated_in_source() {
        let mut destination_db = create_test_database();

        // add a new icon in destination
        let icon_id = destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .track_changes()
            .as_mut()
            .set_icon_custom_new(vec![1, 2, 3, 4])
            .id();

        let mut source_db = destination_db.clone();

        sleep();

        // update the icon in source
        let mut source_entry = source_db.entry_mut(ENTRY1_ID).unwrap();
        let mut source_icon = source_entry.custom_icon_mut().unwrap();
        source_icon.data = vec![5, 6, 7, 8];
        source_icon.last_modification_time = Some(Times::now());

        // perform the merge - this should update the icon in destination
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let icon = destination_db.custom_icon(icon_id).unwrap();
        assert_eq!(icon.data, vec![5, 6, 7, 8]);
    }

    #[test]
    fn test_icon_updated_in_destination() {
        let mut destination_db = create_test_database();

        // add a new icon in destination
        let icon_id = destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .track_changes()
            .as_mut()
            .set_icon_custom_new(vec![1, 2, 3, 4])
            .id();

        let source_db = destination_db.clone();

        sleep();

        // update the icon in destination
        let mut destination_icon = destination_db.custom_icon_mut(icon_id).unwrap();
        destination_icon.data = vec![5, 6, 7, 8];
        destination_icon.last_modification_time = Some(Times::now());

        // perform the merge - this should keep the icon update in destination since it's newer
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let icon = destination_db.custom_icon(icon_id).unwrap();
        assert_eq!(icon.data, vec![5, 6, 7, 8]);
    }

    /// A fixed point in time, `secs` seconds after the epoch.
    fn at(secs: i64) -> DateTime {
        Times::epoch() + jiff::SignedDuration::from_secs(secs)
    }

    fn meta_events(log: &MergeLog) -> Vec<MetaField> {
        log.events
            .iter()
            .filter_map(|e| match &e.target {
                MergeEventTarget::Meta(field) => Some(field.clone()),
                _ => None,
            })
            .collect()
    }

    fn custom_data_item(value: &str, last_modification_time: Option<DateTime>) -> CustomDataItem {
        CustomDataItem {
            value: Some(CustomDataValue::String(value.to_string())),
            last_modification_time,
        }
    }

    /// Metadata that was changed more recently in source is taken, and merging again changes
    /// nothing.
    #[test]
    fn test_meta_newer_in_source() {
        let mut destination_db = create_test_database();
        destination_db.meta.database_name = Some("old name".to_string());
        destination_db.meta.database_name_changed = Some(at(1_000));
        destination_db.meta.database_description_changed = Some(at(1_000));
        destination_db.meta.default_username_changed = Some(at(1_000));
        destination_db.meta.settings_changed = Some(at(1_000));

        let mut source_db = destination_db.clone();
        source_db.meta.database_name = Some("new name".to_string());
        source_db.meta.database_name_changed = Some(at(2_000));
        source_db.meta.database_description = Some("new description".to_string());
        source_db.meta.database_description_changed = Some(at(2_000));
        source_db.meta.default_username = Some("jdoe".to_string());
        source_db.meta.default_username_changed = Some(at(2_000));
        source_db.meta.color = Some("#FF0000".parse().unwrap());
        source_db.meta.settings_changed = Some(at(2_000));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(
            meta_events(&merge_result),
            vec![
                MetaField::Color,
                MetaField::DatabaseName,
                MetaField::DatabaseDescription,
                MetaField::DefaultUsername,
            ]
        );
        assert_eq!(destination_db.meta, source_db.meta);

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.events.len(), 0);
        assert_eq!(destination_db.meta, source_db.meta);
    }

    /// Metadata that was changed more recently in destination is kept.
    #[test]
    fn test_meta_newer_in_destination() {
        let mut destination_db = create_test_database();
        destination_db.meta.database_name = Some("new name".to_string());
        destination_db.meta.database_name_changed = Some(at(2_000));
        destination_db.meta.color = Some("#00FF00".parse().unwrap());
        destination_db.meta.settings_changed = Some(at(2_000));

        let mut source_db = destination_db.clone();
        source_db.meta.database_name = Some("old name".to_string());
        source_db.meta.database_name_changed = Some(at(1_000));
        source_db.meta.color = Some("#FF0000".parse().unwrap());
        source_db.meta.settings_changed = Some(at(1_000));

        let expected_meta = destination_db.meta.clone();

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);
        assert_eq!(destination_db.meta, expected_meta);
    }

    /// A newer recycle bin setting is taken, unless the group it points to is not in the merged
    /// database.
    #[test]
    fn test_meta_recycle_bin() {
        let mut destination_db = create_test_database();
        destination_db.meta.recyclebin_enabled = Some(true);
        destination_db.meta.recyclebin_uuid = Some(GROUP1_ID.uuid());
        destination_db.meta.recyclebin_changed = Some(at(1_000));

        let mut source_db = destination_db.clone();
        let bin_id = source_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "Recycle Bin".to_string())
            .id();
        source_db.meta.recyclebin_uuid = Some(bin_id.uuid());
        source_db.meta.recyclebin_changed = Some(at(2_000));

        // the new recycle bin group is created by the merge, so it can be used
        let mut merged_db = destination_db.clone();
        let merge_result = merged_db.merge(&source_db).unwrap();
        assert_eq!(meta_events(&merge_result), vec![MetaField::RecycleBin]);
        assert_eq!(merged_db.meta.recyclebin_uuid, Some(bin_id.uuid()));
        assert_eq!(merged_db.meta.recyclebin_changed, Some(at(2_000)));

        // the new recycle bin group was deleted in destination later on, so keep the old one
        destination_db
            .deleted_objects
            .insert(bin_id.uuid(), Some(Times::now()));
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(meta_events(&merge_result), vec![]);
        assert!(destination_db.group(bin_id).is_none());
        assert_eq!(destination_db.meta.recyclebin_uuid, Some(GROUP1_ID.uuid()));
        assert_eq!(destination_db.meta.recyclebin_changed, Some(at(2_000)));
    }

    /// Database-wide custom data items are merged one by one.
    #[test]
    fn test_meta_custom_data() {
        let mut destination_db = create_test_database();
        let custom_data = &mut destination_db.meta.custom_data;
        custom_data.insert(
            "newer_in_source".into(),
            custom_data_item("dest", Some(at(1_000))),
        );
        custom_data.insert("newer_in_dest".into(), custom_data_item("dest", Some(at(2_000))));
        custom_data.insert("only_in_dest".into(), custom_data_item("dest", Some(at(1_000))));
        custom_data.insert("untimed".into(), custom_data_item("dest", None));

        let mut source_db = destination_db.clone();
        let custom_data = &mut source_db.meta.custom_data;
        custom_data.insert(
            "newer_in_source".into(),
            custom_data_item("source", Some(at(2_000))),
        );
        custom_data.insert(
            "newer_in_dest".into(),
            custom_data_item("source", Some(at(1_000))),
        );
        custom_data.remove("only_in_dest");
        custom_data.insert("only_in_source".into(), custom_data_item("source", None));
        custom_data.insert("untimed".into(), custom_data_item("source", None));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(
            meta_events(&merge_result),
            vec![
                MetaField::CustomData("newer_in_source".into()),
                MetaField::CustomData("only_in_source".into()),
            ]
        );

        let value = |key: &str| destination_db.meta.custom_data.get(key).unwrap().value.clone();
        let text = |s: &str| Some(CustomDataValue::String(s.to_string()));
        assert_eq!(value("newer_in_source"), text("source"));
        assert_eq!(value("newer_in_dest"), text("dest"));
        assert_eq!(value("only_in_dest"), text("dest"));
        assert_eq!(value("only_in_source"), text("source"));
        // neither item has a timestamp and the source settings are not newer
        assert_eq!(value("untimed"), text("dest"));

        // with newer source settings, an item without timestamps is taken from source
        source_db.meta.settings_changed = Some(Times::now());
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(
            meta_events(&merge_result),
            vec![MetaField::CustomData("untimed".into())]
        );
        assert_eq!(
            destination_db.meta.custom_data.get("untimed").unwrap().value,
            text("source")
        );
    }

    /// Deletion records are copied for objects that the destination never had, keeping the earlier
    /// deletion time for objects deleted on both sides.
    #[test]
    fn test_deleted_objects_are_merged() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let never_in_dest = uuid!("00000000-0000-0000-0000-0000000000a1");
        let deleted_later_in_source = uuid!("00000000-0000-0000-0000-0000000000a2");
        let deleted_earlier_in_source = uuid!("00000000-0000-0000-0000-0000000000a3");

        destination_db
            .deleted_objects
            .insert(deleted_later_in_source, Some(at(1_000)));
        destination_db
            .deleted_objects
            .insert(deleted_earlier_in_source, Some(at(2_000)));

        source_db.deleted_objects.insert(never_in_dest, Some(at(1_000)));
        source_db
            .deleted_objects
            .insert(deleted_later_in_source, Some(at(2_000)));
        source_db
            .deleted_objects
            .insert(deleted_earlier_in_source, Some(at(1_000)));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        let events: Vec<_> = merge_result
            .events
            .iter()
            .map(|e| match (&e.target, &e.event_type) {
                (MergeEventTarget::DeletedObject(uuid), MergeEventType::Created) => (*uuid, "created"),
                (MergeEventTarget::DeletedObject(uuid), MergeEventType::Updated) => (*uuid, "updated"),
                _ => panic!("unexpected event {:?}", e),
            })
            .collect();
        assert_eq!(
            events,
            vec![(never_in_dest, "created"), (deleted_earlier_in_source, "updated")]
        );

        let deleted = &destination_db.deleted_objects;
        assert_eq!(deleted.get(&never_in_dest), Some(&Some(at(1_000))));
        assert_eq!(deleted.get(&deleted_later_in_source), Some(&Some(at(1_000))));
        assert_eq!(deleted.get(&deleted_earlier_in_source), Some(&Some(at(1_000))));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.events.len(), 0);
    }

    /// An entry deleted in destination but changed later in source comes back, and its deletion
    /// record is dropped.
    #[test]
    fn test_deleted_object_record_dropped_when_restored() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        destination_db.entry_mut(ENTRY1_ID).unwrap().remove();
        destination_db
            .deleted_objects
            .insert(ENTRY1_ID.uuid(), Some(at(1_000)));

        source_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::TITLE, "changed after deletion"));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        let deleted_object_events: Vec<_> = merge_result
            .events
            .iter()
            .filter(|e| matches!(e.target, MergeEventTarget::DeletedObject(_)))
            .collect();
        assert_eq!(deleted_object_events.len(), 1);
        assert!(matches!(
            (&deleted_object_events[0].target, &deleted_object_events[0].event_type),
            (MergeEventTarget::DeletedObject(uuid), MergeEventType::Deleted) if *uuid == ENTRY1_ID.uuid()
        ));
        assert!(destination_db.entry(ENTRY1_ID).is_some());
        assert!(!destination_db.deleted_objects.contains_key(&ENTRY1_ID.uuid()));
    }

    /// A point in time `secs` seconds from now, later than any timestamp in a database made by
    /// `create_test_database`.
    fn later(secs: i64) -> DateTime {
        Times::now() + jiff::SignedDuration::from_secs(secs)
    }

    /// Set the time of every deletion recorded in `db`.
    fn set_deletion_times(db: &mut Database, time: DateTime) {
        for deletion_time in db.deleted_objects.values_mut() {
            *deletion_time = Some(time);
        }
    }

    /// The parent of every entry and group in a database, to compare the outcome of merges.
    fn layout(db: &Database) -> (BTreeMap<Uuid, Uuid>, BTreeMap<Uuid, Option<Uuid>>) {
        let entries = db
            .entries
            .values()
            .map(|e| (e.id.uuid(), e.parent.uuid()))
            .collect();
        let groups = db
            .groups
            .values()
            .map(|g| (g.id.uuid(), g.parent.map(|p| p.uuid())))
            .collect();
        (entries, groups)
    }

    /// Merge `a` and `b` both ways, check that both merges end with the same entries and groups
    /// in the same places, and that merging again changes nothing. Returns the merge into `a`.
    fn merge_both_ways(a: &Database, b: &Database) -> Database {
        let mut into_a = a.clone();
        into_a.merge(b).unwrap();
        let mut into_b = b.clone();
        into_b.merge(a).unwrap();
        assert_eq!(layout(&into_a), layout(&into_b));

        let merged = into_a.clone();
        let merge_result = into_a.merge(b).unwrap();
        assert_eq!(merge_result.events.len(), 0, "{:?}", merge_result.events);
        let merge_result = into_a.merge(&into_b).unwrap();
        assert_eq!(merge_result.events.len(), 0, "{:?}", merge_result.events);
        assert_eq!(layout(&into_a), layout(&merged));

        merged
    }

    /// Test that a group deleted in one database is kept when the other database changed an
    /// entry in one of its subgroups after the deletion, whichever way the merge goes.
    #[test]
    fn test_deleted_group_keeps_entry_changed_in_subgroup() {
        let mut changed_db = create_test_database();
        let mut deleted_db = changed_db.clone();

        deleted_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();
        set_deletion_times(&mut deleted_db, later(10));

        changed_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::TITLE, "changed after deletion"));
        changed_db.entry_mut(ENTRY2_ID).unwrap().times.last_modification = Some(later(20));

        // the deletion in the changed database
        let mut merged = changed_db.clone();
        let merge_result = merged.merge(&deleted_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0, "{:?}", merge_result.events);

        // the change in the database it was deleted from
        let mut merged = deleted_db.clone();
        merged.merge(&changed_db).unwrap();
        let entry = merged.entry(ENTRY2_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("changed after deletion"));
        assert_eq!(entry.parent, SUBGROUP1_ID);
        assert_eq!(merged.group(SUBGROUP1_ID).unwrap().parent, Some(GROUP1_ID));
        for id in [ENTRY2_ID.uuid(), SUBGROUP1_ID.uuid(), GROUP1_ID.uuid()] {
            assert!(!merged.deleted_objects.contains_key(&id));
        }

        merge_both_ways(&changed_db, &deleted_db);
    }

    /// Test that a group deleted in one database is kept when the other database moved an entry
    /// into it after the deletion, while the group's empty subgroup still goes.
    #[test]
    fn test_deleted_group_keeps_entry_moved_into_it() {
        let mut moved_db = create_test_database();
        let mut deleted_db = moved_db.clone();

        deleted_db
            .group_mut(GROUP2_ID)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();
        set_deletion_times(&mut deleted_db, later(10));

        moved_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .unwrap();
        moved_db.entry_mut(ENTRY1_ID).unwrap().times.location_changed = Some(later(20));

        for merged in [
            merge_both_ways(&moved_db, &deleted_db),
            merge_both_ways(&deleted_db, &moved_db),
        ] {
            assert_eq!(merged.entry(ENTRY1_ID).unwrap().parent, GROUP2_ID);
            assert_eq!(merged.group(GROUP2_ID).unwrap().parent, Some(ROOT_GROUP_ID));
            assert!(merged.group(SUBGROUP2_ID).is_none());
            assert!(merged.deleted_objects.contains_key(&SUBGROUP2_ID.uuid()));
            assert!(!merged.deleted_objects.contains_key(&GROUP2_ID.uuid()));
        }

        let mut merged = moved_db.clone();
        let merge_result = merged.merge(&deleted_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1); // delete subgroup

        let mut merged = deleted_db.clone();
        let merge_result = merged.merge(&moved_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        // recreate group, move entry, drop the group's deletion record
        assert_eq!(merge_result.events.len(), 3, "{:?}", merge_result.events);
    }

    /// Test that a group deleted in one database is kept when the other database added an entry
    /// to it before the deletion, without the deleting database seeing that entry.
    #[test]
    fn test_deleted_group_keeps_entry_added_concurrently() {
        let mut added_db = create_test_database();
        let mut deleted_db = added_db.clone();

        let new_entry_id = added_db
            .group_mut(GROUP2_ID)
            .unwrap()
            .add_entry()
            .edit(|e| e.set_unprotected(fields::TITLE, "added concurrently"))
            .id();

        deleted_db
            .group_mut(GROUP2_ID)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();
        set_deletion_times(&mut deleted_db, later(10));

        for merged in [
            merge_both_ways(&added_db, &deleted_db),
            merge_both_ways(&deleted_db, &added_db),
        ] {
            assert_eq!(merged.entry(new_entry_id).unwrap().parent, GROUP2_ID);
            assert!(merged.group(SUBGROUP2_ID).is_none());
        }
    }

    /// Test that an empty group deleted in one database is kept when the other database moved it
    /// after the deletion, even if its `last_modification` timestamp is older than the deletion.
    #[test]
    fn test_deleted_group_keeps_moved_empty_group() {
        let mut moved_db = create_test_database();
        let mut deleted_db = moved_db.clone();

        deleted_db
            .group_mut(SUBGROUP2_ID)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();
        set_deletion_times(&mut deleted_db, later(10));

        moved_db
            .group_mut(SUBGROUP2_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP1_ID)
            .unwrap();
        moved_db.group_mut(SUBGROUP2_ID).unwrap().times.location_changed = Some(later(20));

        for merged in [
            merge_both_ways(&moved_db, &deleted_db),
            merge_both_ways(&deleted_db, &moved_db),
        ] {
            assert_eq!(merged.group(SUBGROUP2_ID).unwrap().parent, Some(GROUP1_ID));
            assert!(!merged.deleted_objects.contains_key(&SUBGROUP2_ID.uuid()));
        }
    }

    /// Test that a group without a modification timestamp that was deleted in the destination is
    /// skipped without emitting spurious warnings when temporarily re-added and removed.
    #[test]
    fn test_deleted_group_without_modification_time_has_no_warnings() {
        let mut source_db = create_test_database();
        source_db.group_mut(SUBGROUP2_ID).unwrap().times.last_modification = None;

        let mut dest_db = source_db.clone();
        dest_db
            .group_mut(SUBGROUP2_ID)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();
        set_deletion_times(&mut dest_db, later(10));

        let merge_result = dest_db.merge(&source_db).unwrap();
        assert!(merge_result.warnings.is_empty(), "{:?}", merge_result.warnings);
        assert!(merge_result.events.is_empty(), "{:?}", merge_result.events);
        assert!(dest_db.group(SUBGROUP2_ID).is_none());
    }

    /// Test that the destination's version of an entry is kept in the history when a newer
    /// version without history replaces it.
    #[test]
    fn test_replaced_version_is_kept_without_history() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        source_db.entry_mut(ENTRY1_ID).unwrap().edit(|e| {
            e.set_unprotected(fields::TITLE, "changed without history");
            e.times.last_modification = Some(later(10));
        });

        destination_db.merge(&source_db).unwrap();
        let entry = destination_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("changed without history"));
        let history = entry.history.clone().unwrap();
        assert_eq!(history.entries.len(), 1);
        assert_eq!(history.entries[0].get(fields::TITLE), Some("entry1"));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.events.len(), 0);
    }

    /// Test that the destination's version of an entry is filed in the history only once, in
    /// order, when the source changed the entry more than once since.
    #[test]
    fn test_replaced_version_is_filed_once() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        source_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::TITLE, "first change"));
        source_db.entry_mut(ENTRY1_ID).unwrap().times.last_modification = Some(later(10));
        source_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::TITLE, "second change"));
        source_db.entry_mut(ENTRY1_ID).unwrap().times.last_modification = Some(later(20));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.events.len(), 1);
        let entry = destination_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("second change"));
        let history = entry.history.clone().unwrap();
        assert_history_ordered(&history);
        let titles: Vec<_> = history.entries.iter().map(|e| e.get(fields::TITLE)).collect();
        assert_eq!(titles, [Some("first change"), Some("entry1")]);
    }

    /// Test that versions only one side has in its history are kept when both sides end on the
    /// same version, and that merging back and forth files them only once.
    #[test]
    fn test_same_version_merges_histories() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        // each side tries another title and goes back, all within the same second
        let time = Some(later(10));
        for (db, tried) in [
            (&mut destination_db, "tried in dest"),
            (&mut source_db, "tried in source"),
        ] {
            for title in [tried, "entry1"] {
                let mut entry = db.entry_mut(ENTRY1_ID).unwrap();
                entry.edit_tracking(|e| e.set_unprotected(fields::TITLE, title));
                entry.times.last_modification = time;
            }
        }

        let merged_db = merge_both_ways(&destination_db, &source_db);
        let entry = merged_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("entry1"));
        let history = entry.history.clone().unwrap();
        let titles: Vec<_> = history.entries.iter().map(|e| e.get(fields::TITLE)).collect();
        assert_eq!(
            titles,
            [Some("tried in dest"), Some("tried in source"), Some("entry1")]
        );
    }

    /// Test that history versions without a modification time are not added again by each merge.
    #[test]
    fn test_same_version_merges_untimed_history_once() {
        let mut source_db = create_test_database();
        for title in ["first", "second"] {
            let mut entry = source_db.entry_mut(ENTRY1_ID).unwrap();
            entry.times.last_modification = None;
            entry.edit_tracking(|e| e.set_unprotected(fields::TITLE, title));
        }
        let mut destination_db = source_db.clone();
        destination_db.entry_mut(ENTRY1_ID).unwrap().history = None;

        destination_db.merge(&source_db).unwrap();
        assert!(destination_db.merge(&source_db).unwrap().events.is_empty());
        let history = destination_db.entry(ENTRY1_ID).unwrap().history.clone().unwrap();
        assert_eq!(history.entries.len(), 2);
    }

    #[test]
    fn test_unrelated_databases() {
        let mut destination_db = Database::new();
        let mut source_db = Database::new();
        source_db
            .root_mut()
            .add_entry()
            .track_changes()
            .set_icon_custom_new(vec![1, 2, 3, 4]);
        let destination_before = destination_db.clone();

        let merge_result = destination_db.merge(&source_db);

        assert!(matches!(
            merge_result,
            Err(MergeError::UnrelatedDatabases { destination_root, source_root })
                if destination_root == destination_db.root().id() && source_root == source_db.root().id()
        ));
        assert_eq!(destination_db, destination_before);
    }
}
