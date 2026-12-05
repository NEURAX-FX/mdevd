/* ISC license. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>  /* major, minor */
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>

#include <skalibs/types.h>
#include <skalibs/strerr.h>
#include <skalibs/posixplz.h>

#include "mdevd-internal.h"

 /* Device node primitives: existing entries are never overwritten. */

int mdevd_name_ok (char const *path)
{
  if (strlen(path) >= PATH_MAX) return 0 ;
  for (;;)
  {
    size_t n = strcspn(path, "/") ;
    if (!n || (path[0] == '.' && (n == 1 || (n == 2 && path[1] == '.')))) return 0 ;
    if (!path[n]) return 1 ;
    path += n + 1 ;
  }
}

int mdevd_mkparents (char const *path)
{
  size_t n = strlen(path) ;
  char s[n + 1] ;
  size_t i = 1 ;  /* never try to mkdir "" for an absolute path */
  memcpy(s, path, n + 1) ;
  for (; i < n ; i++)
  {
    if (s[i] != '/' || s[i-1] == '/') continue ;
    s[i] = 0 ;
    if (mkdir(s, 0755) < 0 && errno != EEXIST) return 0 ;
    s[i] = '/' ;
  }
  return 1 ;
}

 /* 1: the right node is there. 0: nothing is there. -1: error, or errno = EEXIST if something else is there */

int mdevd_node_check (char const *path, mode_t type, dev_t dev)
{
  struct stat st ;
  if (lstat(path, &st) < 0) return errno == ENOENT || errno == ENOTDIR ? 0 : -1 ;
  if ((st.st_mode & S_IFMT) == type && st.st_rdev == dev) return 1 ;
  return (errno = EEXIST, -1) ;
}

static void print_dryrun (char const *what, char const *path, mode_t type, dev_t dev, mode_t mode, uid_t uid, gid_t gid)
{
  char fmtmaj[UINT_FMT] ;
  char fmtmin[UINT_FMT] ;
  char fmtmode[UINT_OFMT] ;
  char fmtuid[UID_FMT] ;
  char fmtgid[GID_FMT] ;
  fmtmaj[uint_fmt(fmtmaj, major(dev))] = 0 ;
  fmtmin[uint_fmt(fmtmin, minor(dev))] = 0 ;
  fmtmode[uint_ofmt(fmtmode, mode & 07777)] = 0 ;
  fmtuid[uid_fmt(fmtuid, uid)] = 0 ;
  fmtgid[gid_fmt(fmtgid, gid)] = 0 ;
  strerr_warni("dry run: ", what, " ", path, S_ISBLK(type) ? " b " : " c ", fmtmaj, " ", fmtmin, " mode ", fmtmode, " owner ", fmtuid, ":", fmtgid) ;
}

 /* Publish non-default ownership and special mode bits before udev can see the node. */

static int make_node (char const *path, mode_t type, dev_t dev, mode_t mode, uid_t uid, gid_t gid)
{
  char const *last ;
  size_t n ;
  char tmp[PATH_MAX] ;
  int r, e ;
  if (!uid && !gid && !(mode & 07000)) return mknod(path, type | mode, dev) ;
  last = strrchr(path, '/') ;
  n = last ? last - path + 1 : 0 ;
  if (n + sizeof(".mdevd.XXXXXX/node") > sizeof(tmp)) return (errno = ENAMETOOLONG, -1) ;
  memcpy(tmp, path, n) ;
  memcpy(tmp + n, ".mdevd.XXXXXX", sizeof(".mdevd.XXXXXX")) ;
  if (!mkdtemp(tmp)) return -1 ;
  n += sizeof(".mdevd.XXXXXX") - 1 ;
  memcpy(tmp + n, "/node", sizeof("/node")) ;
  r = mknod(tmp, type | 0600, dev) ;
  if (!r)
  {
    if ((uid || gid) && chown(tmp, uid, gid) < 0) r = -1 ;
    if (!r && chmod(tmp, mode) < 0) r = -1 ;
    if (!r) r = link(tmp, path) ;
    e = errno ;
    unlink_void(tmp) ;
  }
  else e = errno ;
  tmp[n] = 0 ;
  rmdir(tmp) ;
  return (errno = e, r) ;
}

 /* 1: created. 0: was already there. -1: error (EEXIST means a conflicting entry). */

int mdevd_node_create (char const *path, mode_t type, dev_t dev, mode_t mode, uid_t uid, gid_t gid, unsigned int flags)
{
  int r ;
  if (flags & MDEVD_NODE_CHECKONLY) return 0 ;
  if (flags & MDEVD_NODE_DRYRUN)
  {
    print_dryrun("mknod", path, type, dev, mode, uid, gid) ;
    return 1 ;
  }
  r = mdevd_node_check(path, type, dev) ;
  if (r) return r > 0 ? 0 : -1 ;
  if (!mdevd_mkparents(path)) return -1 ;
  if (!make_node(path, type, dev, mode & 07777, uid, gid)) return 1 ;
  if (errno == EEXIST)
  {
    r = mdevd_node_check(path, type, dev) ;
    if (r > 0) return 0 ;
    if (!r) errno = EEXIST ;
  }
  return -1 ;
}

 /* 1: removed. 0: nothing to remove (absent, or not the node we were told about). -1: error */

int mdevd_node_remove (char const *path, mode_t type, dev_t dev, unsigned int flags)
{
  int r = mdevd_node_check(path, type, dev) ;
  if (r <= 0) return r < 0 && errno != EEXIST ? -1 : 0 ;
  if (flags & MDEVD_NODE_CHECKONLY) return 0 ;
  if (flags & MDEVD_NODE_DRYRUN)
  {
    print_dryrun("unlink", path, type, dev, 0, 0, 0) ;
    return 1 ;
  }
  if (unlink(path) < 0) return errno == ENOENT ? 0 : -1 ;
  return 1 ;
}

 /* Remove now-empty parent directories, like devtmpfs does. Relative paths only. */

void mdevd_rmparents (char const *path)
{
  size_t n = strlen(path) ;
  char s[n + 1] ;
  if (path[0] == '/') return ;
  memcpy(s, path, n + 1) ;
  for (;;)
  {
    char *p = strrchr(s, '/') ;
    if (!p || p == s) return ;
    *p = 0 ;
    if (rmdir(s) < 0) return ;
  }
}
