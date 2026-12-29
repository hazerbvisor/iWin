/* Linux-only host helper. Link against a pinned, static wimlib 1.14.5.
 * All view reads are within validated physical ISO ranges. GNU ld wrappers
 * apply only inside this private executable, to the read-only selected file;
 * no mounts, preload libraries, guest code or archive writes are involved.
 */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "wimlib.h"
#include "wimlib/file_io.h"

#define MAX_EXTENTS 256
#define MAX_MEDIA (UINT64_C(16) << 30)

struct range { uint64_t start, size; };
static struct range extents[MAX_EXTENTS];
static unsigned nr;
static uint64_t view_size;
static struct stat64 selected;
static int selected_fd = -1;

extern int __real_fstat64(int, struct stat64 *);
extern int __real_full_read(struct filedes *, void *, size_t);
extern int __real_full_pread(struct filedes *, void *, size_t, off_t);
extern off_t __real_filedes_seek(struct filedes *, off_t);

static bool same_file(const struct stat64 *st) {
    return selected_fd >= 0 && S_ISREG(st->st_mode) &&
           st->st_dev == selected.st_dev && st->st_ino == selected.st_ino;
}

static bool is_view(int fd) {
    struct stat64 st;
    return __real_fstat64(fd, &st) == 0 && same_file(&st);
}

int __wrap_fstat64(int fd, struct stat64 *st) {
    int ret = __real_fstat64(fd, st);
    if (!ret && same_file(st))
        st->st_size = view_size;
    return ret;
}

static int view_pread(int fd, void *out, size_t count, off_t off) {
    if (off < 0 || (uint64_t)off > view_size || count > view_size - (uint64_t)off) {
        errno = EINVAL;
        return WIMLIB_ERR_UNEXPECTED_END_OF_FILE;
    }
    uint64_t pos = (uint64_t)off;
    unsigned char *buf = out;
    for (unsigned i = 0; count && i < nr; i++) {
        if (pos >= extents[i].size) {
            pos -= extents[i].size;
            continue;
        }
        uint64_t n = extents[i].size - pos;
        size_t span = n < count ? (size_t)n : count;
        uint64_t physical = extents[i].start + pos;
        while (span) {
            size_t request = span > (1U << 20) ? (1U << 20) : span;
            ssize_t got = pread(fd, buf, request, (off_t)physical);
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0) {
                if (!got) {
                    errno = EINVAL;
                    return WIMLIB_ERR_UNEXPECTED_END_OF_FILE;
                }
                return WIMLIB_ERR_READ;
            }
            physical += got;
            count -= got;
            span -= got;
            buf += got;
        }
        pos = 0;
    }
    if (count) {
        errno = EINVAL;
        return WIMLIB_ERR_UNEXPECTED_END_OF_FILE;
    }
    return 0;
}

int __wrap_full_read(struct filedes *fd, void *buf, size_t count) {
    if (!is_view(fd->fd))
        return __real_full_read(fd, buf, count);
    int ret = view_pread(fd->fd, buf, count, fd->offset);
    if (!ret)
        fd->offset += count;
    return ret;
}

int __wrap_full_pread(struct filedes *fd, void *buf, size_t count, off_t off) {
    if (!is_view(fd->fd))
        return __real_full_pread(fd, buf, count, off);
    return view_pread(fd->fd, buf, count, off);
}

off_t __wrap_filedes_seek(struct filedes *fd, off_t offset) {
    if (!is_view(fd->fd))
        return __real_filedes_seek(fd, offset);
    if (offset < 0 || (uint64_t)offset > view_size) {
        errno = EINVAL;
        return -1;
    }
    fd->offset = offset;
    return offset;
}

static bool number(const char *s, char **end, uint64_t *out) {
    if (*s < '0' || *s > '9')
        return false;
    errno = 0;
    *out = strtoull(s, end, 10);
    return !errno && *end != s;
}

static bool map_range(const char *s, uint64_t media_size) {
    struct range r;
    char *end;
    if (!number(s, &end, &r.start) || *end != ':' ||
        !number(end + 1, &end, &r.size) || *end ||
        !r.size || r.start > media_size || r.size > media_size - r.start ||
        r.size > media_size - view_size || nr == MAX_EXTENTS)
        return false;
    for (unsigned i = 0; i < nr; ++i)
        if (extents[i].start < r.start + r.size && r.start < extents[i].start + extents[i].size)
            return false;
    extents[nr++] = r;
    view_size += r.size;
    return true;
}

static bool member_ok(const char *s) {
    const char *suffix;
    if (!strncmp(s, "Windows/System32/", 17)) {
        s += 17;
        suffix = ".dll";
    } else if (!strncmp(s, "Windows/", 8)) {
        s += 8;
        suffix = ".exe";
    } else {
        return false;
    }
    size_t n = strlen(s);
    if (n < 5 || n > 124 || strcmp(s + n - 4, suffix) || strstr(s, ".."))
        return false;
    if (!((*s >= 'a' && *s <= 'z') || (*s >= '0' && *s <= '9') || *s == '_'))
        return false;
    for (; *s; ++s)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= '0' && *s <= '9') ||
              *s == '_' || *s == '-' || *s == '.'))
            return false;
    return true;
}

int main(int argc, char **argv) {
    uint64_t index;
    char *end;
    if (argc < 5 || argc > 4 + MAX_EXTENTS ||
        !number(argv[2], &end, &index) || *end || index < 1 || index > 128 ||
        !member_ok(argv[3])) {
        fputs("usage: iso-wim-view ISO INDEX MEMBER OFFSET:LENGTH...\n", stderr);
        return 1;
    }
    if (wimlib_get_version() != ((UINT32_C(1) << 20) | (UINT32_C(14) << 10) | 5)) {
        fputs("expected static wimlib 1.14.5\n", stderr);
        return 1;
    }
    int fd = open(argv[1], O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0 || __real_fstat64(fd, &selected) ||
        !S_ISREG(selected.st_mode) || selected.st_size <= 0 ||
        (uint64_t)selected.st_size > MAX_MEDIA) {
        fputs("expected regular ISO no larger than 16 GiB\n", stderr);
        if (fd >= 0) close(fd);
        return 1;
    }
    for (int i = 4; i < argc; ++i)
        if (!map_range(argv[i], selected.st_size)) {
            fputs("invalid ISO extent map\n", stderr);
            close(fd);
            return 1;
        }
    char magic[8];
    if (view_size < 208 || view_pread(fd, magic, sizeof magic, 0) ||
        memcmp(magic, "MSWIM\0\0\0", 8)) {
        fputs("WIM/ESD signature missing in view\n", stderr);
        close(fd);
        return 1;
    }
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    selected_fd = fd;
    WIMStruct *wim = NULL;
    int ret = wimlib_global_init(WIMLIB_INIT_FLAG_DEFAULT_CASE_INSENSITIVE);
    if (!ret)
        ret = wimlib_open_wim(path, WIMLIB_OPEN_FLAG_ERROR_IF_SPLIT, &wim);
    if (!ret) {
        const char *member = argv[3];
        ret = wimlib_extract_paths(wim, index, ".", &member, 1, WIMLIB_EXTRACT_FLAG_TO_STDOUT);
    }
    if (ret)
        fprintf(stderr, "wimlib read-only ISO view: %s (%d)\n", wimlib_get_error_string((enum wimlib_error_code)ret), ret);
    if (wim)
        wimlib_free(wim);
    wimlib_global_cleanup();
    selected_fd = -1;
    close(fd);
    return ret ? (ret < 256 ? ret : 1) : 0;
}
