#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h> /* flock */
#include <sys/stat.h>
#include <unistd.h>

#include "container.h"
#include "utils.h"

/* ========================================================================= */
/* Naming (docs/DECISIONS.md D71):                                          */
/*                                                                           */
/*   migr-<owner>                     the first backup of a user            */
/*   migr-<owner>-YYYY-MM-DD[-N]      when that name belongs to another     */
/*                                    install; N counts from 2              */
/* followed by ".partial" while the backup is being created, and by         */
/* ".updating" while a finished one is updated in place (D72).              */
/*                                                                           */
/* <owner> is the user's name, reduced to characters every destination     */
/* filesystem accepts. Which backup belongs to whom is decided by the       */
/* manifest, never by the name.                                             */
/* ========================================================================= */

#define CONTAINER_PREFIX "migr-"
#define CONTAINER_OWNER_MAX 32
#define CONTAINER_DATE_LEN 10 /* "YYYY-MM-DD" */
#define CONTAINER_PARTIAL_SUFFIX ".partial"
#define CONTAINER_UPDATING_SUFFIX ".updating"

typedef enum {
    NAME_FINISHED,
    NAME_PARTIAL,
    NAME_UPDATING
} NameState;

#ifdef CONTAINER_TEST_HOOKS
static ContainerTestReserveHook container_test_reserve_hook;
static void *container_test_reserve_hook_context;

void container_test_set_reserve_hook(ContainerTestReserveHook hook,
                                     void *context)
{
    container_test_reserve_hook = hook;
    container_test_reserve_hook_context = context;
}

static void container_test_after_partial_mkdir(int dir_fd,
                                               const char *partial_name)
{
    if (container_test_reserve_hook != NULL)
        container_test_reserve_hook(dir_fd, partial_name,
                                    container_test_reserve_hook_context);
}
#else
static void container_test_after_partial_mkdir(int dir_fd,
                                               const char *partial_name)
{
    (void)dir_fd;
    (void)partial_name;
}
#endif

static int name_char_valid(unsigned char c)
{
    return isalnum(c) || c == '.' || c == '_' || c == '-';
}

static int ends_with(const char *name, const char *suffix)
{
    size_t length = strlen(name), suffix_length = strlen(suffix);
    return length > suffix_length &&
           strcmp(name + length - suffix_length, suffix) == 0;
}

// "migr-<owner>": owner characters outside the portable set become '_'. The
// dot is kept inside a name but not at its start, where it would hide it.
static void build_base(const char *owner, char out[CONTAINER_NAME_MAX])
{
    size_t length = strlen(CONTAINER_PREFIX);
    memcpy(out, CONTAINER_PREFIX, length);
    for (size_t i = 0; owner != NULL && owner[i] != '\0' &&
                       i < CONTAINER_OWNER_MAX; i++)
    {
        unsigned char c = (unsigned char)owner[i];
        out[length++] = name_char_valid(c) && !(i == 0 && c == '.')
            ? (char)c : '_';
    }
    if (length == strlen(CONTAINER_PREFIX))
        out[length++] = '_';
    out[length] = '\0';
}

// The index-th name for base: base itself, then base-YYYY-MM-DD, then
// base-YYYY-MM-DD-2, -3, ... with the local date of when.
static int build_names(const char *base, int index, time_t when,
                       char final_out[CONTAINER_NAME_MAX],
                       char partial_out[CONTAINER_NAME_MAX])
{
    int n;
    if (index == 0)
        n = snprintf(final_out, CONTAINER_NAME_MAX, "%s", base);
    else
    {
        struct tm tmbuf;
        if (localtime_r(&when, &tmbuf) == NULL)
            return -1;
        char date[CONTAINER_DATE_LEN + 1];
        if (strftime(date, sizeof(date), "%Y-%m-%d", &tmbuf) !=
            CONTAINER_DATE_LEN)
            return -1;
        n = index == 1
            ? snprintf(final_out, CONTAINER_NAME_MAX, "%s-%s", base, date)
            : snprintf(final_out, CONTAINER_NAME_MAX, "%s-%s-%d", base, date,
                       index);
    }
    if (n < 0 || n >= CONTAINER_NAME_MAX)
        return -1;
    n = snprintf(partial_out, CONTAINER_NAME_MAX, "%s" CONTAINER_PARTIAL_SUFFIX,
                 final_out);
    return n < 0 || n >= CONTAINER_NAME_MAX ? -1 : 0;
}

// Whether stem (a name without its state suffix) is base, base-YYYY-MM-DD,
// or base-YYYY-MM-DD-N with N >= 2 and no leading zero: exactly what
// build_names() writes. Sets *index_out to the index that wrote it.
static int stem_matches_base(const char *stem, size_t stem_length,
                             const char *base, int *index_out)
{
    size_t base_length = strlen(base);
    if (stem_length < base_length || strncmp(stem, base, base_length) != 0)
        return 0;
    const char *rest = stem + base_length;
    size_t rest_length = stem_length - base_length;
    if (rest_length == 0)
    {
        *index_out = 0;
        return 1;
    }
    if (rest_length < 1 + CONTAINER_DATE_LEN || rest[0] != '-')
        return 0;
    const char *date = rest + 1;
    for (size_t i = 0; i < CONTAINER_DATE_LEN; i++)
        if ((i == 4 || i == 7) ? date[i] != '-'
                               : !isdigit((unsigned char)date[i]))
            return 0;
    const char *number = date + CONTAINER_DATE_LEN;
    size_t number_length = rest_length - 1 - CONTAINER_DATE_LEN;
    if (number_length == 0)
    {
        *index_out = 1;
        return 1;
    }
    if (number_length < 2 || number[0] != '-' || number[1] < '1' ||
        number[1] > '9' || number_length > 10)
        return 0;
    long value = 0;
    for (size_t i = 1; i < number_length; i++)
    {
        if (!isdigit((unsigned char)number[i]))
            return 0;
        value = value * 10 + (number[i] - '0');
    }
    if (value < 2 || value >= INT_MAX)
        return 0;
    *index_out = (int)value;
    return 1;
}

// Whether entry is one of base's names, finished or in progress; writes its
// finished name and which state the entry is in.
static int parse_owned_name(const char *entry, const char *base,
                            char final_out[CONTAINER_NAME_MAX],
                            int *index_out, NameState *state_out)
{
    size_t length = strlen(entry);
    if (length >= CONTAINER_NAME_MAX)
        return 0;
    size_t stem_length = length;
    *state_out = NAME_FINISHED;
    if (ends_with(entry, CONTAINER_PARTIAL_SUFFIX))
    {
        stem_length -= strlen(CONTAINER_PARTIAL_SUFFIX);
        *state_out = NAME_PARTIAL;
    }
    else if (ends_with(entry, CONTAINER_UPDATING_SUFFIX))
    {
        stem_length -= strlen(CONTAINER_UPDATING_SUFFIX);
        *state_out = NAME_UPDATING;
    }
    if (!stem_matches_base(entry, stem_length, base, index_out))
        return 0;
    memcpy(final_out, entry, stem_length);
    final_out[stem_length] = '\0';
    return 1;
}

// Whether stem looks like any user's container name, for callers that do not
// know the owner (restore and verify refusing an unfinished backup).
static int stem_is_container_name(const char *stem, size_t stem_length)
{
    size_t prefix_length = strlen(CONTAINER_PREFIX);
    if (stem_length <= prefix_length || stem_length >= CONTAINER_NAME_MAX ||
        strncmp(stem, CONTAINER_PREFIX, prefix_length) != 0)
        return 0;
    for (size_t i = prefix_length; i < stem_length; i++)
        if (!name_char_valid((unsigned char)stem[i]))
            return 0;
    return 1;
}

// Whether a finished backup holds final_name, as itself or while it is
// updated in place. Returns 1 when taken, 0 when free, -1 on error.
static int final_name_taken(int dir_fd, const char *final_name)
{
    char updating[CONTAINER_NAME_MAX];
    int n = snprintf(updating, sizeof(updating), "%s" CONTAINER_UPDATING_SUFFIX,
                     final_name);
    if (n < 0 || (size_t)n >= sizeof(updating))
        return -1;
    struct stat st;
    if (fstatat(dir_fd, final_name, &st, AT_SYMLINK_NOFOLLOW) == 0 ||
        fstatat(dir_fd, updating, &st, AT_SYMLINK_NOFOLLOW) == 0)
        return 1;
    return errno == ENOENT ? 0 : -1;
}

// Removes a partial this invocation just created and does not intend to
// keep. When a lock is held, unlinkat() runs before partial_fd is closed, so a
// successful cleanup removes the name before releasing the lock. partial_fd
// may be -1 if no fd was ever opened. unlinkat() failure is returned to the
// caller rather than being mistaken for successful cleanup.
static int abandon_own_claim(int dir_fd, int partial_fd, const char *partial_name)
{
    int rc = unlinkat(dir_fd, partial_name, AT_REMOVEDIR);
    if (partial_fd >= 0)
        close(partial_fd);
    return rc;
}

ContainerStatus container_reserve_fd(int dest_root_fd, const char *owner,
                                     time_t timestamp, BackupContainer *out)
{
    if (out == NULL || dest_root_fd < 0 || owner == NULL)
        return CONTAINER_ERR_INVALID;

    int dir_fd = fcntl(dest_root_fd, F_DUPFD_CLOEXEC, 0);
    if (dir_fd < 0)
        return CONTAINER_ERR_IO;

    char base[CONTAINER_NAME_MAX];
    build_base(owner, base);

    // suffix < INT_MAX (not <=) so suffix++ below never overflows a signed
    // int; this is a bound derived from the type, not a policy ceiling.
    for (int suffix = 0; suffix < INT_MAX; suffix++)
    {
        char final_name[CONTAINER_NAME_MAX];
        char partial_name[CONTAINER_NAME_MAX];
        if (build_names(base, suffix, timestamp, final_name,
                        partial_name) != 0)
        {
            close(dir_fd);
            return CONTAINER_ERR_IO;
        }

        int taken = final_name_taken(dir_fd, final_name);
        if (taken > 0)
            continue; // final already taken; try next suffix
        if (taken < 0)
        {
            close(dir_fd);
            return CONTAINER_ERR_IO;
        }

        if (mkdirat(dir_fd, partial_name, 0700) != 0)
        {
            if (errno == EEXIST)
                continue; // another process (or a prior run) claimed this suffix
            close(dir_fd);
            return CONTAINER_ERR_IO;
        }

        container_test_after_partial_mkdir(dir_fd, partial_name);

        int partial_fd = openat(dir_fd, partial_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (partial_fd < 0)
        {
            // Nothing was ever locked (openat() itself failed); already
            // failing for this reason regardless of the cleanup's outcome.
            abandon_own_claim(dir_fd, -1, partial_name);
            close(dir_fd);
            return CONTAINER_ERR_IO;
        }

        if (flock(partial_fd, LOCK_EX | LOCK_NB) != 0)
        {
            if (errno == EWOULDBLOCK)
            {
                // A concurrent container_adopt_fd() scan can win this exact
                // partial's lock between our mkdirat() above and here -- a
                // legitimate race, not a fault of ours. It, not us, is
                // responsible for what it's holding; leave the directory
                // alone and try the next suffix, the same way an EEXIST
                // from mkdirat() above is handled.
                close(partial_fd);
                continue;
            }
            // Already failing for this reason regardless of the cleanup's
            // outcome (no lock was ever successfully held here either way).
            abandon_own_claim(dir_fd, partial_fd, partial_name);
            close(dir_fd);
            return CONTAINER_ERR_IO;
        }

        // Post-claim recheck: closes the race where a concurrent invocation
        // finalizes a matching final name between our first check above and
        // here. Only our own just-created (still-empty) partial is removed.
        taken = final_name_taken(dir_fd, final_name);
        if (taken > 0)
        {
            if (abandon_own_claim(dir_fd, partial_fd, partial_name) != 0)
            {
                // Cleanup itself failed: must not silently continue to the
                // next suffix, which would report success while this
                // orphaned, empty, still-locked-by-nobody partial stays
                // behind on disk (docs/DECISIONS.md D15).
                close(dir_fd);
                return CONTAINER_ERR_IO;
            }
            continue;
        }
        if (taken < 0)
        {
            // Already failing for this reason regardless of the cleanup's
            // outcome.
            abandon_own_claim(dir_fd, partial_fd, partial_name);
            close(dir_fd);
            return CONTAINER_ERR_IO;
        }

        out->dir_fd = dir_fd;
        out->partial_fd = partial_fd;
        snprintf(out->partial_name, sizeof(out->partial_name), "%s", partial_name);
        snprintf(out->final_name, sizeof(out->final_name), "%s", final_name);
        out->suffix = suffix;
        out->state = CONTAINER_STATE_PARTIAL;
        return CONTAINER_OK;
    }

    close(dir_fd);
    return CONTAINER_ERR_IO;
}

ContainerStatus container_reserve(const char *dest_root, const char *owner,
                                  time_t timestamp, BackupContainer *out)
{
    if (out == NULL)
        return CONTAINER_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    out->dir_fd = -1;
    out->partial_fd = -1;
    if (dest_root == NULL)
        return CONTAINER_ERR_INVALID;

    int dest_root_fd = open(dest_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dest_root_fd < 0)
        return CONTAINER_ERR_IO;
    ContainerStatus status = container_reserve_fd(dest_root_fd, owner,
                                                  timestamp, out);
    close(dest_root_fd);
    return status;
}

// Opens and locks root_fd's entry name and reads its manifest. Returns 1 with
// *fd_out and *manifest_out owned by the caller, 0 for an entry to pass over
// (gone, locked by a live process, or without a valid manifest), or -1 when
// it could not be examined, which might hide a match.
static int open_candidate(int root_fd, const char *name, int *fd_out,
                          Manifest *manifest_out)
{
    int fd = openat(root_fd, name,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0)
    {
        int lock_errno = errno;
        close(fd);
        return lock_errno == EWOULDBLOCK ? 0 : -1;
    }
    ManifestStatus status = manifest_read_v1_at(fd, manifest_out);
    if (status != MANIFEST_STATUS_VALID)
    {
        close(fd);
        return status == MANIFEST_STATUS_IO_ERROR ? -1 : 0;
    }
    *fd_out = fd;
    return 1;
}

// Whether two backups are written the same way, so one can be updated as the
// other would be: representation and journal version.
static int same_format(const Manifest *a, const Manifest *b)
{
    return a->representation == b->representation &&
           a->sidecar_version == b->sidecar_version;
}

int container_survey_fd(int dest_root_fd, const char *owner,
                        const Manifest *wanted_identity,
                        ContainerSurvey *out)
{
    if (out == NULL || dest_root_fd < 0 || owner == NULL ||
        wanted_identity == NULL)
        return -1;
    memset(out, 0, sizeof(*out));
    int scan_fd = fcntl(dest_root_fd, F_DUPFD_CLOEXEC, 0);
    DIR *dirp = scan_fd >= 0 ? fdopendir(scan_fd) : NULL;
    if (dirp == NULL)
    {
        if (scan_fd >= 0)
            close(scan_fd);
        return -1;
    }
    // The duplicate shares its position with dest_root_fd, which an earlier
    // scan may have left at the end.
    rewinddir(dirp);
    char base[CONTAINER_NAME_MAX];
    build_base(owner, base);

    int result = 0;
    for (;;)
    {
        errno = 0;
        struct dirent *entry = readdir(dirp);
        if (entry == NULL)
        {
            if (errno != 0)
                result = -1;
            break;
        }
        char final_name[CONTAINER_NAME_MAX];
        int suffix;
        NameState state;
        if (!parse_owned_name(entry->d_name, base, final_name, &suffix,
                              &state))
            continue;
        int fd;
        Manifest manifest;
        int opened = open_candidate(dest_root_fd, entry->d_name, &fd,
                                    &manifest);
        if (opened < 0)
        {
            result = -1;
            break;
        }
        if (opened == 0)
            continue;
        if (manifest_install_identity_equal(&manifest, wanted_identity))
        {
            out->own++;
            out->own_size = state == NAME_PARTIAL ? 0 : manifest.size;
            // parse_owned_name() accepted it as shorter than the field.
            memcpy(out->own_name, entry->d_name, strlen(entry->d_name) + 1U);
        }
        else if (state == NAME_FINISHED &&
                 same_format(&manifest, wanted_identity))
        {
            if (out->other == 0)
            {
                memcpy(out->other_name, final_name, sizeof(out->other_name));
                out->other_updated = manifest.updated;
                out->other_size = manifest.size;
            }
            out->other++;
        }
        manifest_free(&manifest);
        close(fd);
    }
    closedir(dirp);
    return result;
}

int container_plain_partial_unusable(int dest_root_fd, const char *owner,
                                     char name_out[CONTAINER_NAME_MAX])
{
    char base[CONTAINER_NAME_MAX], final_name[CONTAINER_NAME_MAX];
    build_base(owner, base);
    if (build_names(base, 0, 0, final_name, name_out) != 0)
        return 0;
    int fd = openat(dest_root_fd, name_out,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    struct stat st;
    int unusable = flock(fd, LOCK_EX | LOCK_NB) == 0 &&
                   fstatat(fd, "manifest.txt", &st, AT_SYMLINK_NOFOLLOW) != 0 &&
                   errno == ENOENT;
    close(fd);
    return unusable;
}

// container_adopt_fd(), also taking other_name, when not NULL, as a finished
// backup of another install in the same format.
static ContainerStatus adopt_fd(int dest_root_fd, const char *owner,
                                const Manifest *wanted_identity,
                                const char *other_name, BackupContainer *out)
{
    if (out == NULL || dest_root_fd < 0 || owner == NULL)
        return CONTAINER_ERR_INVALID;
    if (wanted_identity == NULL)
        return CONTAINER_ERR_INVALID;
    // An invocation that cannot establish its own identity can never resume a
    // partial (docs/DECISIONS.md D15) -- rejected before any scan is attempted.
    if (!wanted_identity->has_source_identity)
        return CONTAINER_ERR_NO_MATCH;

    int root_fd = fcntl(dest_root_fd, F_DUPFD_CLOEXEC, 0);
    if (root_fd < 0)
        return CONTAINER_ERR_IO;
    char base[CONTAINER_NAME_MAX];
    build_base(owner, base);

    // Scanning needs its own fd (readdir position) without a second open() by
    // path: dup the already-open root_fd instead.
    int scan_fd = fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
    if (scan_fd < 0)
    {
        close(root_fd);
        return CONTAINER_ERR_IO;
    }

    DIR *dirp = fdopendir(scan_fd);
    if (dirp == NULL)
    {
        close(scan_fd);
        close(root_fd);
        return CONTAINER_ERR_IO;
    }
    // The duplicate shares its position with dest_root_fd, which an earlier
    // scan (container_survey_fd()) may have left at the end.
    rewinddir(dirp);

    int best_fd = -1;
    char best_partial[CONTAINER_NAME_MAX];
    char best_final[CONTAINER_NAME_MAX];
    int best_suffix = 0;
    NameState best_state = NAME_PARTIAL;
    int found = 0;
    int scan_error = 0;

    for (;;)
    {
        errno = 0;
        struct dirent *entry = readdir(dirp);
        if (entry == NULL)
        {
            if (errno != 0)
                scan_error = 1; // a genuine readdir() fault, distinct from clean EOF
            break;
        }

        char candidate_final[CONTAINER_NAME_MAX];
        int candidate_suffix;
        NameState candidate_state;
        if (!parse_owned_name(entry->d_name, base, candidate_final,
                              &candidate_suffix, &candidate_state))
            continue; // not this owner's grammar (includes "." and "..")

        int cand_fd;
        Manifest cand_manifest;
        int opened = open_candidate(root_fd, entry->d_name, &cand_fd,
                                    &cand_manifest);
        if (opened < 0)
        {
            scan_error = 1; // an unreadable candidate could be hiding a second match
            break;
        }
        if (opened == 0)
            continue;

        // The same install's backup is adopted even when its job changed
        // since (D72): the caller brings it up to date. Another install's
        // is taken only when the user chose it by name (D88).
        int adoptable =
            manifest_install_identity_equal(&cand_manifest, wanted_identity) ||
            (other_name != NULL && candidate_state == NAME_FINISHED &&
             strcmp(entry->d_name, other_name) == 0 &&
             same_format(&cand_manifest, wanted_identity));
        manifest_free(&cand_manifest);
        if (!adoptable)
        {
            close(cand_fd);
            continue;
        }

        // parse_owned_name() already rejects any entry name that would not
        // fit CONTAINER_NAME_MAX, so d_name_len here is provably in range --
        // checked again anyway rather than trusting that invariant blind.
        size_t d_name_len = strlen(entry->d_name);
        if (d_name_len >= sizeof(best_partial))
        {
            scan_error = 1;
            close(cand_fd);
            break;
        }

        found++;
        if (found == 1)
        {
            best_fd = cand_fd;
            memcpy(best_partial, entry->d_name, d_name_len + 1);
            snprintf(best_final, sizeof(best_final), "%s", candidate_final);
            best_suffix = candidate_suffix;
            best_state = candidate_state;
        }
        else
        {
            close(cand_fd); // a second exact match; already ambiguous, keep scanning
        }
    }

    closedir(dirp); // also closes scan_fd

    if (scan_error)
    {
        if (best_fd >= 0)
            close(best_fd);
        close(root_fd);
        return CONTAINER_ERR_IO;
    }
    if (found == 0)
    {
        close(root_fd);
        return CONTAINER_ERR_NO_MATCH;
    }
    if (found > 1)
    {
        close(best_fd);
        close(root_fd);
        return CONTAINER_ERR_AMBIGUOUS;
    }

    // A finished backup is renamed to its ".updating" name while this handle
    // holds its lock, so no one takes it for complete until it is published
    // again (D72). The renamed entry must still be the directory locked.
    if (best_state == NAME_FINISHED)
    {
        char updating[CONTAINER_NAME_MAX];
        int n = snprintf(updating, sizeof(updating),
                         "%s" CONTAINER_UPDATING_SUFFIX, best_final);
        struct stat locked_st, renamed_st;
        ContainerStatus status = CONTAINER_OK;
        if (n < 0 || (size_t)n >= sizeof(updating) ||
            fstat(best_fd, &locked_st) != 0)
            status = CONTAINER_ERR_IO;
        else if (renameat2(root_fd, best_final, root_fd, updating,
                           RENAME_NOREPLACE) != 0)
            status = errno == ENOSYS || errno == EINVAL ||
                     errno == EOPNOTSUPP
                ? CONTAINER_ERR_NOREPLACE : CONTAINER_ERR_IO;
        else if (fstatat(root_fd, updating, &renamed_st,
                         AT_SYMLINK_NOFOLLOW) != 0 ||
                 renamed_st.st_dev != locked_st.st_dev ||
                 renamed_st.st_ino != locked_st.st_ino)
            status = CONTAINER_ERR_IO;
        if (status != CONTAINER_OK)
        {
            close(best_fd);
            close(root_fd);
            return status;
        }
        memcpy(best_partial, updating, (size_t)n + 1U);
    }

    out->dir_fd = root_fd;
    out->partial_fd = best_fd; // the same verified fd; never closed and reopened by name
    snprintf(out->partial_name, sizeof(out->partial_name), "%s", best_partial);
    snprintf(out->final_name, sizeof(out->final_name), "%s", best_final);
    out->suffix = best_suffix;
    out->updating = best_state != NAME_PARTIAL;
    out->from_finished = best_state == NAME_FINISHED;
    out->state = CONTAINER_STATE_PARTIAL;
    return CONTAINER_OK;
}

ContainerStatus container_adopt_fd(int dest_root_fd, const char *owner,
                                   const Manifest *wanted_identity,
                                   BackupContainer *out)
{
    return adopt_fd(dest_root_fd, owner, wanted_identity, NULL, out);
}

ContainerStatus container_adopt_other_fd(int dest_root_fd, const char *owner,
                                         const Manifest *wanted_identity,
                                         const char *other_name,
                                         BackupContainer *out)
{
    if (other_name == NULL)
        return CONTAINER_ERR_INVALID;
    return adopt_fd(dest_root_fd, owner, wanted_identity, other_name, out);
}

ContainerStatus container_adopt(const char *dest_root, const char *owner,
                                const Manifest *wanted_identity,
                                BackupContainer *out)
{
    if (out == NULL)
        return CONTAINER_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    out->dir_fd = -1;
    out->partial_fd = -1;
    if (dest_root == NULL)
        return CONTAINER_ERR_INVALID;

    int dest_root_fd = open(dest_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dest_root_fd < 0)
        return CONTAINER_ERR_IO;
    ContainerStatus status = container_adopt_fd(dest_root_fd, owner,
                                                wanted_identity, out);
    close(dest_root_fd);
    return status;
}

ContainerStatus container_finalize(BackupContainer *container)
{
    if (container == NULL || container->state != CONTAINER_STATE_PARTIAL)
        return CONTAINER_ERR_INVALID;

    if (syncfs(container->partial_fd) != 0)
        return CONTAINER_ERR_IO;

    if (renameat2(container->dir_fd, container->partial_name,
                  container->dir_fd, container->final_name,
                  RENAME_NOREPLACE) != 0)
    {
        switch (errno)
        {
            case EEXIST:
                return CONTAINER_ERR_FINAL_EXISTS;
            case ENOSYS:
            case EINVAL:
            case EOPNOTSUPP:
                return CONTAINER_ERR_NOREPLACE;
            default:
                return CONTAINER_ERR_IO;
        }
    }

    container->state = CONTAINER_STATE_FINALIZED;

    /*
     * The payload was flushed before publication. A directory-fsync failure
     * leaves only the rename's crash durability uncertain; the rename itself
     * succeeded, so do not misreport the finalized container as a failure.
     */
    (void)fsync(container->dir_fd);

    return CONTAINER_OK;
}

ContainerStatus container_restore_finished_name(BackupContainer *container)
{
    if (container == NULL || container->state != CONTAINER_STATE_PARTIAL ||
        !container->from_finished)
        return CONTAINER_ERR_INVALID;
    if (renameat2(container->dir_fd, container->partial_name,
                  container->dir_fd, container->final_name,
                  RENAME_NOREPLACE) != 0)
        return CONTAINER_ERR_IO;
    container->state = CONTAINER_STATE_FINALIZED;
    return CONTAINER_OK;
}

static const int guard_signals[] = { SIGINT, SIGTERM, SIGHUP };
#define GUARD_SIGNAL_COUNT (sizeof(guard_signals) / sizeof(guard_signals[0]))
static struct sigaction guard_saved[GUARD_SIGNAL_COUNT];
static int guard_dir_fd = -1;
static char guard_updating[CONTAINER_NAME_MAX];
static char guard_final[CONTAINER_NAME_MAX];

static void guard_signal_handler(int signal_number)
{
    (void)renameat2(guard_dir_fd, guard_updating, guard_dir_fd, guard_final,
                    RENAME_NOREPLACE);
    signal(signal_number, SIG_DFL);
    raise(signal_number);
}

void container_guard_finished_name(const BackupContainer *container)
{
    if (container == NULL || container->state != CONTAINER_STATE_PARTIAL ||
        !container->from_finished || guard_dir_fd >= 0)
        return;
    memcpy(guard_updating, container->partial_name, sizeof(guard_updating));
    memcpy(guard_final, container->final_name, sizeof(guard_final));
    guard_dir_fd = container->dir_fd;
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = guard_signal_handler;
    sigfillset(&action.sa_mask);
    // A signal the caller ignores (nohup's SIGHUP) stays ignored.
    for (size_t index = 0; index < GUARD_SIGNAL_COUNT; index++)
        if (sigaction(guard_signals[index], NULL, &guard_saved[index]) == 0 &&
            guard_saved[index].sa_handler != SIG_IGN)
            sigaction(guard_signals[index], &action, NULL);
}

void container_unguard_finished_name(void)
{
    if (guard_dir_fd < 0)
        return;
    for (size_t index = 0; index < GUARD_SIGNAL_COUNT; index++)
        sigaction(guard_signals[index], &guard_saved[index], NULL);
    guard_dir_fd = -1;
}

void container_close(BackupContainer *container)
{
    if (container == NULL)
        return;
    if (container->state != CONTAINER_STATE_EMPTY)
    {
        if (container->partial_fd >= 0)
            close(container->partial_fd);
        if (container->dir_fd >= 0)
            close(container->dir_fd);
    }
    memset(container, 0, sizeof(*container));
    container->dir_fd = -1;
    container->partial_fd = -1;
}

int container_root_fd(const BackupContainer *container)
{
    if (container == NULL || container->state == CONTAINER_STATE_EMPTY)
        return -1;
    return container->partial_fd;
}

const char *container_current_name(const BackupContainer *container)
{
    if (container == NULL)
        return NULL;
    if (container->state == CONTAINER_STATE_FINALIZED)
        return container->final_name;
    if (container->state == CONTAINER_STATE_PARTIAL)
        return container->partial_name;
    return NULL;
}

int container_name_is_partial(const char *name)
{
    if (name == NULL)
        return 0;
    const char *suffix = ends_with(name, CONTAINER_PARTIAL_SUFFIX)
        ? CONTAINER_PARTIAL_SUFFIX
        : ends_with(name, CONTAINER_UPDATING_SUFFIX)
            ? CONTAINER_UPDATING_SUFFIX : NULL;
    return suffix != NULL &&
           stem_is_container_name(name, strlen(name) - strlen(suffix));
}

int container_name_is_final(const char *name)
{
    return name != NULL && !container_name_is_partial(name) &&
           stem_is_container_name(name, strlen(name));
}

/* ------------------------------------------------------------------------- */
/* Staging (docs/DECISIONS.md D110)                                          */
/* ------------------------------------------------------------------------- */

int container_staging_open(int container_fd)
{
    if (mkdirat(container_fd, CONTAINER_STAGING_NAME, 0700) != 0 &&
        errno != EEXIST)
        return -1;
    return openat(container_fd, CONTAINER_STAGING_NAME,
                  O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

// Every file in staging/ is a run's unfinished work (D110): an update's
// copy, or the journal a repair was rebuilding.
int container_staging_remove(int container_fd)
{
    int fd = openat(container_fd, CONTAINER_STAGING_NAME,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    int scan_fd = dup_cloexec(fd);
    DIR *directory = scan_fd < 0 ? NULL : fdopendir(scan_fd);
    int result = directory == NULL ? -1 : 0;
    if (directory == NULL && scan_fd >= 0)
        close(scan_fd);
    while (directory != NULL)
    {
        errno = 0;
        struct dirent *item = readdir(directory);
        if (item == NULL)
        {
            if (errno != 0)
                result = -1;
            break;
        }
        if (strcmp(item->d_name, ".") != 0 &&
            strcmp(item->d_name, "..") != 0 &&
            unlinkat(fd, item->d_name, 0) != 0 && errno != ENOENT)
        {
            result = -1;
            break;
        }
    }
    int saved = errno;
    if (directory != NULL)
        closedir(directory);
    close(fd);
    errno = saved;
    if (result == 0 &&
        unlinkat(container_fd, CONTAINER_STAGING_NAME, AT_REMOVEDIR) != 0)
        result = -1;
    return result;
}

int container_staging_remove_at(int dest_root_fd, const char *name)
{
    int fd = openat(dest_root_fd, name,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    int result = 0;
    if (flock(fd, LOCK_EX | LOCK_NB) == 0)
        result = container_staging_remove(fd);
    else if (errno != EWOULDBLOCK)
        result = -1;
    int saved = errno;
    close(fd);
    errno = saved;
    return result;
}

/* ------------------------------------------------------------------------- */
/* Items to copy again (docs/DECISIONS.md D107)                              */
/* ------------------------------------------------------------------------- */

#define RECOPY_LIST_MAX_BYTES (64U * 1024U * 1024U)

int recopy_list_add(RecopyList *list, const char *root, const char *path,
                    size_t path_length)
{
    size_t root_length = strlen(root);
    size_t needed = root_length + path_length + 2U;
    char *data = array_reserve(list->data, &list->capacity, list->length,
                               needed, 1U, 4096U, RECOPY_LIST_MAX_BYTES);
    if (data == NULL)
        return -1;
    list->data = data;
    memcpy(data + list->length, root, root_length + 1U);
    list->length += root_length + 1U;
    memcpy(data + list->length, path, path_length);
    list->length += path_length;
    data[list->length++] = '\0';
    return 0;
}

int recopy_list_write(int container_fd, const RecopyList *list)
{
    // Written beside and renamed over the list, so a run that stops halfway
    // leaves the old list or the new one.
    static const char temporary[] = CONTAINER_RECOPY_NAME ".new";
    int fd = openat(container_fd, temporary,
                    O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    int failed = write_all(fd, list->data, list->length) != 0 ||
                 fsync(fd) != 0;
    int saved = errno;
    if (close(fd) != 0 && !failed)
    {
        failed = 1;
        saved = errno;
    }
    if (!failed && renameat(container_fd, temporary, container_fd,
                            CONTAINER_RECOPY_NAME) != 0)
    {
        failed = 1;
        saved = errno;
    }
    if (failed)
    {
        (void)unlinkat(container_fd, temporary, 0);
        errno = saved;
        return -1;
    }
    return 0;
}

static int recopy_item_compare(const void *left_pointer,
                               const void *right_pointer)
{
    const RecopyItem *left = left_pointer;
    const RecopyItem *right = right_pointer;
    int order = strcmp(left->root, right->root);
    return order != 0 ? order : strcmp(left->path, right->path);
}

int recopy_list_read(int container_fd, RecopyList *list)
{
    memset(list, 0, sizeof(*list));
    int fd = openat(container_fd, CONTAINER_RECOPY_NAME,
                    O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    struct stat st;
    int bad = fstat(fd, &st) != 0 ? errno
        : !S_ISREG(st.st_mode) ||
              (uintmax_t)st.st_size > RECOPY_LIST_MAX_BYTES ? EINVAL
                                                            : 0;
    if (bad != 0)
    {
        close(fd);
        errno = bad;
        return -1;
    }
    size_t size = (size_t)st.st_size;
    list->data = malloc(size + 1U);
    ssize_t got = list->data == NULL ? -1 : read(fd, list->data, size + 1U);
    int saved = errno;
    close(fd);
    if (got < 0 || (size_t)got != size)
    {
        recopy_list_free(list);
        errno = got < 0 ? saved : EINVAL;
        return -1;
    }
    list->length = size;

    size_t strings = 0;
    for (size_t index = 0; index < size; index++)
        strings += list->data[index] == '\0';
    if (size != 0 && (list->data[size - 1U] != '\0' || strings % 2U != 0))
    {
        recopy_list_free(list);
        errno = EINVAL;
        return -1;
    }
    list->count = strings / 2U;
    if (list->count == 0)
        return 0;
    list->items = malloc(list->count * sizeof(*list->items));
    if (list->items == NULL)
    {
        recopy_list_free(list);
        return -1;
    }
    const char *cursor = list->data;
    for (size_t index = 0; index < list->count; index++)
    {
        list->items[index].root = cursor;
        cursor += strlen(cursor) + 1U;
        list->items[index].path = cursor;
        cursor += strlen(cursor) + 1U;
    }
    qsort(list->items, list->count, sizeof(*list->items),
          recopy_item_compare);
    return 0;
}

int recopy_list_contains(const RecopyList *list, const char *root,
                         const char *path)
{
    if (list == NULL || list->count == 0)
        return 0;
    RecopyItem key = { root, path };
    return bsearch(&key, list->items, list->count, sizeof(*list->items),
                   recopy_item_compare) != NULL;
}

int recopy_list_covers(const RecopyList *list, const char *root,
                       const char *path)
{
    size_t length = strlen(path);
    for (size_t i = 0; list != NULL && i < list->count; i++)
    {
        const char *item = list->items[i].path;
        if (strcmp(list->items[i].root, root) == 0 &&
            (length == 0 ||
             (strncmp(item, path, length) == 0 &&
              (item[length] == '\0' || item[length] == '/'))))
            return 1;
    }
    return 0;
}

int recopy_list_remove(int container_fd)
{
    if (unlinkat(container_fd, CONTAINER_RECOPY_NAME, 0) == 0 ||
        errno == ENOENT)
        return 0;
    return -1;
}

void recopy_list_free(RecopyList *list)
{
    free(list->data);
    free(list->items);
    memset(list, 0, sizeof(*list));
}
