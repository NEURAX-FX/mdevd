/* ISC license. */

#include <sys/types.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <skalibs/uint64.h>
#include <skalibs/types.h>
#include <skalibs/djbunix.h>
#include <skalibs/allreadwrite.h>
#include <skalibs/posixplz.h>

#include "mdevd-internal.h"

 /*
    The SEQNUM barrier file is the IPC between mdevd and mdevd-sync.
    Content: "<last handled SEQNUM> <pid of mdevd>\n".
    It is rewritten atomically (write + rename) after every handled
    uevent, so readers either see the old or the new value, and an
    inotify watch on the directory (IN_MOVED_TO) wakes them up.
    The pid allows readers to detect a dead mdevd and not wait for it.
 */

int mdevd_seqfile_write (char const *file, uint64_t seq, pid_t pid)
{
  char buf[UINT64_FMT + UINT_FMT + 2] ;
  size_t n = strlen(file) ;
  char tmp[n + sizeof(".XXXXXX")] ;
  int fd, e ;
  size_t m = uint64_fmt(buf, seq) ;
  buf[m++] = ' ' ;
  m += uint_fmt(buf + m, (unsigned int)pid) ;
  buf[m++] = '\n' ;
  memcpy(tmp, file, n) ;
  memcpy(tmp + n, ".XXXXXX", sizeof(".XXXXXX")) ;
  fd = mkstemp(tmp) ;
  if (fd < 0) return 0 ;
  if (allwrite(fd, buf, m) != m || fchmod(fd, 0644) < 0)
  {
    e = errno ;
    fd_close(fd) ;
  }
  else if (close(fd) < 0) e = errno ;
  else if (rename(tmp, file) == 0) return 1 ;
  else e = errno ;
  unlink_void(tmp) ;
  return (errno = e, 0) ;
}

 /* 1: read. 0: no file. -1: error */

int mdevd_seqfile_read (char const *file, uint64_t *seq, pid_t *pid)
{
  char buf[UINT64_FMT + UINT_FMT + 2] ;
  unsigned int p ;
  size_t i, j ;
  struct stat st ;
  ssize_t r ;
  int fd = open(file, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW) ;
  if (fd < 0) return errno == ENOENT ? 0 : -1 ;
  if (fstat(fd, &st) < 0) { fd_close(fd) ; return -1 ; }
  if (!S_ISREG(st.st_mode)) { fd_close(fd) ; return (errno = EPROTO, -1) ; }
  r = fd_read(fd, buf, sizeof(buf) - 1) ;
  fd_close(fd) ;
  if (r < 0) return -1 ;
  buf[r] = 0 ;
  i = uint64_scan(buf, seq) ;
  if (!i || buf[i] != ' ') return (errno = EPROTO, -1) ;
  j = uint_scan(buf + i + 1, &p) ;
  if (!j || !p || p > INT_MAX || i + j + 2 != (size_t)r || buf[i + j + 1] != '\n') return (errno = EPROTO, -1) ;
  *pid = (pid_t)p ;
  return 1 ;
}
