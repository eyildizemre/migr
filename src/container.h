#ifndef CONTAINER_H
#define CONTAINER_H

#include <stddef.h> /* size_t */
#include <time.h> /* time_t */

#include "manifest.h" /* Manifest */

/**
 * @brief The atomic backup container lifecycle (docs/DECISIONS.md D15).
 *
 * A container reserves a root directory for migr-owned control artifacts; every
 * user-derived object lives under that root's data/ (out of this module's scope --
 * see container_reserve()'s doc comment). This module owns only naming, claiming,
 * locking, adoption, and atomic publication of the container directory itself:
 *
 *   1. container_reserve()  -- claim a fresh, uniquely-named ".partial" directory.
 *   2. container_adopt()    -- resume a specific interrupted backup's ".partial".
 *   3. container_finalize() -- publish a reserved/adopted container atomically.
 *   4. container_close()    -- release the handle's fds (and thus its lock);
 *                              never deletes anything on disk.
 *
 * Every distinguishable outcome of those four calls.
 */
typedef enum {
    CONTAINER_OK = 0,
    CONTAINER_ERR_IO,           /**< open/stat/mkdir/lock/rename failed for a reason
                                     unrelated to the specific conditions below. */
    CONTAINER_ERR_NO_MATCH,     /**< adopt: nothing under dest_root matches
                                     wanted_identity (including: wanted_identity
                                     itself carries no source identity, which can
                                     never match anything -- docs/DECISIONS.md D15). */
    CONTAINER_ERR_AMBIGUOUS,    /**< adopt: more than one unlocked container matches
                                     wanted_identity exactly; resuming would be a guess. */
    CONTAINER_ERR_FINAL_EXISTS, /**< finalize: the final name is already taken. */
    CONTAINER_ERR_NOREPLACE,    /**< finalize: the destination filesystem/kernel does
                                     not support atomic no-replace rename here. */
    CONTAINER_ERR_INVALID       /**< a NULL out-param, or a handle not in the state
                                     the call requires (e.g. finalize on an empty or
                                     already-finalized handle). Caller programming
                                     error, not a runtime condition. */
} ContainerStatus;

/**
 * @brief Distinguishes an unused handle from a claimed-but-unpublished container
 * from a published one, so the zero-initialized case is safe by construction:
 * CONTAINER_STATE_EMPTY is 0, so a zeroed BackupContainer already reports "nothing
 * to release" without any separate sentinel or "initialized" flag.
 */
typedef enum {
    CONTAINER_STATE_EMPTY = 0, /**< zero-init default; no fd is owned. */
    CONTAINER_STATE_PARTIAL,   /**< reserve()/adopt() succeeded; ".partial" is live. */
    CONTAINER_STATE_FINALIZED  /**< finalize() succeeded; the final name is live. */
} ContainerState;

/**
 * @brief "migr-<owner>-YYYY-MM-DD-N" with an owner of up to 32 characters,
 * plus ".partial", plus a NUL: 68 bytes at most, rounded up (D71).
 */
#define CONTAINER_NAME_MAX 96

/**
 * @brief A caller-owned handle on one backup container.
 *
 * Fields are populated only by container_reserve()/container_adopt() and are
 * implementation detail: callers should treat this as opaque and go through the
 * API rather than reading or writing fields directly. It is safe to declare a
 * BackupContainer on the stack and zero it (BackupContainer c = {0};); every
 * function here tolerates and expects that as the initial state.
 *
 * partial_fd is retained (not reopened by name) for the handle's entire
 * lifetime, including after a successful finalize(): the rename changes the
 * directory's name, not its identity, so the same fd continues to refer to the
 * same inode. Holding it is also what keeps this handle's flock() held.
 */
typedef struct BackupContainer {
    ContainerState state;
    int  dir_fd;                        /**< dest_root, opened once, O_CLOEXEC. */
    int  partial_fd;                    /**< the container directory itself, O_CLOEXEC;
                                              valid whenever state != CONTAINER_STATE_EMPTY. */
    char partial_name[CONTAINER_NAME_MAX]; /**< leaf name while in progress: the
                                                 ".partial" or ".updating" name. */
    char final_name[CONTAINER_NAME_MAX];   /**< leaf name once finalized. */
    int  suffix;                        /**< which name was used: 0 plain, 1 dated,
                                              N >= 2 the "-N" after the date. */
    int  updating;                      /**< adopted a finished backup (or one
                                              already being updated), now under
                                              its ".updating" name (D72). */
    int  from_finished;                 /**< this handle renamed a finished
                                              backup to ".updating". */
} BackupContainer;

/**
 * @brief Claims a fresh container under an already-open destination root.
 *
 * dest_root_fd is borrowed and remains open and owned by the caller. The
 * function duplicates it immediately; the returned handle owns its own
 * destination and partial-directory fds and does not depend on the caller's
 * fd after this call returns. All naming, claiming, locking, and cleanup
 * semantics are identical to container_reserve().
 *
 * @param dest_root_fd Open directory fd for the destination root.
 * @param owner The user the backup belongs to; see container_reserve().
 * @param timestamp Naming clock, interpreted in local time.
 * @param out Caller-provided handle. The fd entry point does not initialize
 *             it before use; callers should pass a zeroed handle, while the
 *             path wrapper retains the historical initialization contract.
 * @return CONTAINER_OK, CONTAINER_ERR_IO, or CONTAINER_ERR_INVALID.
 */
ContainerStatus container_reserve_fd(int dest_root_fd, const char *owner,
                                     time_t timestamp, BackupContainer *out);

/**
 * @brief Adopts a matching partial under an already-open destination root.
 *
 * dest_root_fd is borrowed and duplicated immediately. The returned handle
 * owns independent fds, including the locked partial candidate. All scan,
 * identity, ambiguity, and fail-closed semantics are identical to
 * container_adopt().
 *
 * @param dest_root_fd Open directory fd for the destination root.
 * @param owner The user whose names are scanned; see container_reserve().
 * @param wanted_identity Identity that the candidate manifest must match.
 * @param out Caller-provided handle; the path wrapper retains the historical
 *             zeroing contract.
 * @return CONTAINER_OK, CONTAINER_ERR_NO_MATCH, CONTAINER_ERR_AMBIGUOUS,
 *         CONTAINER_ERR_IO, or CONTAINER_ERR_INVALID.
 */
ContainerStatus container_adopt_fd(int dest_root_fd, const char *owner,
                                   const Manifest *wanted_identity,
                                   BackupContainer *out);

/**
 * @brief What an update would find under a destination root for owner
 * (docs/DECISIONS.md D88).
 */
typedef struct {
    size_t own;   /**< backups of this install, finished or in progress. */
    off_t own_size; /**< the recorded size of the last of those, when it
                         holds a whole backup: finished or being updated,
                         not a first one interrupted (D98); else 0. */
    char own_name[CONTAINER_NAME_MAX]; /**< the last of those, under its
                                            current name. */
    size_t other; /**< finished backups of another install in the same
                       format (representation and journal version). */
    char other_name[CONTAINER_NAME_MAX]; /**< the first of those. */
    time_t other_updated; /**< when it was last taken; 0 when unrecorded. */
    off_t other_size; /**< its recorded size (D98); 0 when unrecorded. */
} ContainerSurvey;

/**
 * @brief Counts owner's backups under dest_root_fd as container_adopt_fd()
 * would see them, without taking any: those of wanted_identity's install,
 * and finished ones of another install that could be updated instead.
 * Entries locked by a live process or without a valid manifest are passed
 * over.
 *
 * @return 0, or -1 when the destination or an entry could not be examined.
 */
int container_survey_fd(int dest_root_fd, const char *owner,
                        const Manifest *wanted_identity,
                        ContainerSurvey *out);

/**
 * @brief Whether owner's partial under its plain name is one an earlier run
 * left without a manifest: no live process holds it, and it cannot be
 * resumed, as nothing tells whose backup it is.
 *
 * @param name_out Receives that partial's leaf name.
 * @return Non-zero if it is, 0 if it is not or could not be examined.
 */
int container_plain_partial_unusable(int dest_root_fd, const char *owner,
                                     char name_out[CONTAINER_NAME_MAX]);

/**
 * @brief container_adopt_fd(), also taking the finished backup named
 * other_name (a leaf name) when it was taken by another install in the same
 * format, as the user chose (docs/DECISIONS.md D88). It is adopted like this
 * install's own; the caller's manifest then gives it this install's identity.
 *
 * @return As container_adopt_fd(); CONTAINER_ERR_INVALID also for a NULL
 *         other_name.
 */
ContainerStatus container_adopt_other_fd(int dest_root_fd, const char *owner,
                                         const Manifest *wanted_identity,
                                         const char *other_name,
                                         BackupContainer *out);

/**
 * @brief Claims a fresh, uniquely-named ".partial" container under dest_root.
 *
 * Names are tried in order (docs/DECISIONS.md D71): "migr-<owner>", then
 * "migr-<owner>-YYYY-MM-DD" with timestamp's local date, then that name with
 * "-2", "-3", ... (no bound but int's range). owner characters outside
 * [A-Za-z0-9._-] become '_' and it is cut to 32 characters. Candidate
 * allocation considers both the partial and final forms of each name and
 * atomically claims the first free one. timestamp is passed in rather than
 * read here so tests can supply a fixed value.
 *
 * dest_root is opened exactly once; every subsequent check uses that same
 * directory fd (fstatat/mkdirat/openat), so a path-level swap of dest_root
 * after this call cannot affect which directory is actually claimed.
 *
 * This call only reserves the container directory. Writing manifest.txt or
 * any payload under data/ is the caller's responsibility, done after this
 * returns CONTAINER_OK and before container_finalize().
 *
 * @param dest_root Destination directory the container is created under.
 * @param owner     The user the backup belongs to, for its name.
 * @param timestamp Naming clock, interpreted in local time.
 * @param out       Zeroed and populated on any return; CONTAINER_OK leaves it
 *                  holding an owned handle the caller must eventually pass to
 *                  container_finalize() and/or container_close().
 * @return CONTAINER_OK, CONTAINER_ERR_IO, or CONTAINER_ERR_INVALID (NULL out,
 *         dest_root, or owner).
 */
ContainerStatus container_reserve(const char *dest_root, const char *owner,
                                  time_t timestamp, BackupContainer *out);

/**
 * @brief Takes over the one existing backup under dest_root that belongs to
 * the same install as wanted_identity: an interrupted one to resume, or a
 * finished one to update in place (docs/DECISIONS.md D72).
 *
 * Scans dest_root's entries, considering only the names container_reserve()
 * can produce for owner, finished, ".partial", or ".updating"
 * (docs/DECISIONS.md D71). Each candidate is opened by directory fd (never
 * re-resolved by path) and flock(LOCK_EX | LOCK_NB)'d before its manifest is
 * read: a candidate another live process already holds is skipped as "in
 * use", not treated as an error. Only a manifest that reads back
 * MANIFEST_STATUS_VALID and satisfies manifest_install_identity_equal()
 * counts as a match; missing, legacy, malformed, or unknown-version
 * manifests are simply not adoptable. A wanted_identity with no source
 * identity can never match anything (docs/DECISIONS.md D15) and is rejected
 * before any scan is attempted.
 *
 * Any operational failure while scanning, opening a candidate, or reading
 * its manifest -- as opposed to that candidate simply not matching -- makes
 * the whole call fail closed (CONTAINER_ERR_IO) even if exactly one match was
 * already found: an entry this call could not read might have been a second
 * match it never got to see.
 *
 * A finished match is renamed to "<name>.updating" (renameat2 with
 * RENAME_NOREPLACE) while its lock is held, and out->updating is set, as it
 * is for a match already named ".updating". On the single-match success
 * path, the same fd already opened, locked, and verified during the scan is
 * transferred into *out; it is never closed and reopened by name.
 *
 * @param dest_root      Destination directory to scan.
 * @param owner          The user whose names are scanned.
 * @param wanted_identity The identity (docs/DECISIONS.md D15) an existing
 *                        container's manifest must match to be taken over.
 * @param out            Zeroed and populated on any return; CONTAINER_OK
 *                        leaves it holding an owned, locked handle.
 * @return CONTAINER_OK, CONTAINER_ERR_NO_MATCH, CONTAINER_ERR_AMBIGUOUS,
 *         CONTAINER_ERR_NOREPLACE (a finished match could not be renamed
 *         atomically), CONTAINER_ERR_IO, or CONTAINER_ERR_INVALID (NULL out,
 *         dest_root, owner, or wanted_identity).
 */
ContainerStatus container_adopt(const char *dest_root, const char *owner,
                                const Manifest *wanted_identity,
                                BackupContainer *out);

/**
 * @brief Atomically publishes a reserved/adopted container under its final name.
 *
 * Uses renameat2(..., RENAME_NOREPLACE): finalization can never silently
 * replace an existing final container. On any failure the partial is left
 * exactly as it was and container remains a valid CONTAINER_STATE_PARTIAL
 * handle -- the caller may retry, abandon it for a later adopt(), or close().
 *
 * @param container Must be a handle in CONTAINER_STATE_PARTIAL (as left by a
 *                   successful container_reserve()/container_adopt()).
 * @return CONTAINER_OK, CONTAINER_ERR_FINAL_EXISTS, CONTAINER_ERR_NOREPLACE,
 *         CONTAINER_ERR_IO, or CONTAINER_ERR_INVALID (NULL, or wrong state).
 */
ContainerStatus container_finalize(BackupContainer *container);

/**
 * @brief Gives a finished backup that this handle renamed for an update its
 * finished name back, for a run that stops before changing anything in it
 * (docs/DECISIONS.md D72). Nothing is synced: nothing was written.
 *
 * @return CONTAINER_OK, CONTAINER_ERR_IO, or CONTAINER_ERR_INVALID (a handle
 *         that did not rename a finished backup, or is not in progress).
 */
ContainerStatus container_restore_finished_name(BackupContainer *container);

/**
 * @brief Until container_unguard_finished_name(), an interrupt (SIGINT,
 * SIGTERM, SIGHUP) gives the finished backup this handle renamed for an
 * update its finished name back before the process ends, as
 * container_restore_finished_name() does for a run that stops by itself.
 * For the time before anything in the backup changes. Does nothing for a
 * handle that did not rename a finished backup.
 */
void container_guard_finished_name(const BackupContainer *container);

/** @brief Ends container_guard_finished_name(); safe when not guarding. */
void container_unguard_finished_name(void);

/**
 * @brief Releases container's fds (and thus any flock() it holds) and zeroes it.
 *
 * Never deletes anything on disk: an unfinalized partial is left in place for
 * a later container_adopt() to resume, and a finalized container is of course
 * left in place as the completed backup. Safe to call on NULL and on an
 * already-zeroed (CONTAINER_STATE_EMPTY) handle -- neither closes anything.
 */
void container_close(BackupContainer *container);

/**
 * @brief The container directory's own fd, for writing control artifacts and
 * data/ beneath it.
 *
 * Borrowed, not transferred: the handle keeps ownership (and keeps its flock()
 * held through this same fd), so the caller must not close it. Valid for as
 * long as the handle is not closed -- including across container_finalize(),
 * which renames the directory without changing its identity.
 *
 * @return The fd, or -1 for NULL or a handle in CONTAINER_STATE_EMPTY.
 */
int container_root_fd(const BackupContainer *container);

/**
 * @brief The container's live leaf name: the ".partial" name while reserved or
 * adopted, the published name once finalized.
 *
 * Lets a caller report where a container actually is without reaching into the
 * handle or reconstructing the name from the D71 grammar itself.
 *
 * @return A pointer into the handle (valid until it is closed or reused), or
 *         NULL for NULL or a handle in CONTAINER_STATE_EMPTY.
 */
const char *container_current_name(const BackupContainer *container);

/**
 * @brief Whether name is any user's in-progress container name ("migr-"
 * followed by name characters, then ".partial" or ".updating";
 * docs/DECISIONS.md D71, D72) --
 * i.e. an in-progress or abandoned container, not a finalized one. The
 * owner is not known here, so the check is by shape only.
 *
 * @param name A single path component (a leaf name, not a full path).
 * @return Non-zero if name matches the partial-container grammar, 0 otherwise
 *         (including a NULL name).
 */
int container_name_is_partial(const char *name);

/**
 * @brief Whether name is any user's finished container name: the shape
 * container_name_is_partial() accepts, without its suffix.
 *
 * @param name A single path component (a leaf name, not a full path).
 * @return Non-zero if name matches the finalized-container grammar, 0
 *         otherwise (including a NULL name).
 */
int container_name_is_final(const char *name);

/*
 * An update writes a copy that replaces one the backup holds into staging/
 * at the container's top first, then renames it over the old one, so a read
 * that fails or an interrupt leaves the old copy (docs/DECISIONS.md D110).
 * The folder is migr's by its place, like logs/: an update holds one file
 * there at a time, under CONTAINER_STAGED_NAME, and a repair the journal it
 * rebuilds (D111); a finished backup has none.
 */
#define CONTAINER_STAGING_NAME "staging"
#define CONTAINER_STAGED_NAME "copy"

/* The container a capture stages its copies in. Borrowed. */
typedef struct BackupStaging {
    int container_fd;
} BackupStaging;

/* Opens staging/, made if missing. The fd, or -1 with errno. */
int container_staging_open(int container_fd);

/* Removes staging/ and the files in it; none is not an error. 0, or -1 with
 * errno. */
int container_staging_remove(int container_fd);

/* container_staging_remove() for the backup name under dest_root_fd, unless
 * a running migr holds it. 0, or -1 with errno. */
int container_staging_remove_at(int dest_root_fd, const char *name);

/*
 * The items `migr verify` found damaged, which the next update copies again
 * although their source is unchanged (docs/DECISIONS.md D107). The file
 * holds pairs of NUL-terminated strings: the item's root (its payload path
 * in a native backup, its id in a portable one) and its path in that root.
 */
#define CONTAINER_RECOPY_NAME "recopy.list"

typedef struct {
    const char *root;
    const char *path;
} RecopyItem;

typedef struct RecopyList {
    char *data;
    size_t length;
    size_t capacity;
    RecopyItem *items; /* Sorted, once read. */
    size_t count;
} RecopyList;

/* Adds an item; path need not be NUL-terminated. 0, or -1 with errno. */
int recopy_list_add(RecopyList *list, const char *root, const char *path,
                    size_t path_length);

/* Writes the list into the container, replacing any earlier one. 0, or -1
 * with errno. */
int recopy_list_write(int container_fd, const RecopyList *list);

/* Reads the container's list; none is an empty list. 0, or -1 with errno
 * (EINVAL for a malformed list). */
int recopy_list_read(int container_fd, RecopyList *list);

int recopy_list_contains(const RecopyList *list, const char *root,
                         const char *path);

/* True when an item of root is path or below it; "" covers the whole root. */
int recopy_list_covers(const RecopyList *list, const char *root,
                       const char *path);

/* Removes the container's list; none is not an error. 0, or -1 with errno. */
int recopy_list_remove(int container_fd);

void recopy_list_free(RecopyList *list);

#ifdef CONTAINER_TEST_HOOKS
/**
 * @brief Fires inside container_reserve_fd(), synchronously, immediately
 * after mkdirat() creates a candidate partial and before it is opened or
 * locked -- deterministically simulating a concurrent container_adopt_fd()
 * scan that opens and flock()s the same just-created directory before
 * container_reserve_fd() gets to it, without needing a real, timing-
 * dependent race between two processes.
 *
 * @param dir_fd Destination root's directory fd (same one container_reserve_fd()
 *               itself uses; the hook may openat() the candidate through it).
 * @param partial_name The just-created partial's leaf name.
 */
typedef void (*ContainerTestReserveHook)(int dir_fd, const char *partial_name,
                                         void *context);

void container_test_set_reserve_hook(ContainerTestReserveHook hook,
                                     void *context);
#endif

#endif
