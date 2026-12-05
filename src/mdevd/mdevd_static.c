/* ISC license. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>  /* makedev */
#include <sys/utsname.h>
#include <unistd.h>
#include <stdlib.h>
#include <dirent.h>
#include <string.h>
#include <errno.h>
#include <pwd.h>
#include <grp.h>

#include <skalibs/types.h>
#include <skalibs/strerr.h>
#include <skalibs/stralloc.h>
#include <skalibs/djbunix.h>

#include "mdevd-internal.h"

 /*
    Static device node declarations.

    One declaration per line, fields separated by spaces or tabs,
    lines starting with '#' are comments. Paths are relative to slashdev.

      c NAME MAJOR MINOR[-MINORHI] [MODE [OWNER]]   character device(s)
      b NAME MAJOR MINOR[-MINORHI] [MODE [OWNER]]   block device(s)
      d NAME [MODE [OWNER]]                         directory
      l NAME TARGET                                 symbolic link

    MODE is octal (default 0600 for nodes, 0755 for directories).
    OWNER is user, user:group or :group, by name or number (default 0:0).
    A MINOR-MINORHI range declares one node per minor; in NAME, %n
    expands to the index in the range (starting at 0), %m to the minor
    number, %M to the major number and %% to a literal %.

    Existing entries are never modified: static declarations only fill
    the gaps, so they can safely be (re)applied at every start and
    every reload, and they never fight with devtmpfs, the container
    manager's bind mounts, or systemd-udevd's permission handling.
 */

#define STATIC_RANGE_MAX 4096
#define STATIC_FIELDS_MAX 6

static void warn_line (char const *file, unsigned int line, char const *s1, char const *s2)
{
  char fmt[UINT_FMT] ;
  fmt[uint_fmt(fmt, line)] = 0 ;
  strerr_warnw(file, ":", fmt, ": ", s1, s2) ;
}

static void warnsys_line (char const *file, unsigned int line, char const *s1, char const *s2)
{
  char fmt[UINT_FMT] ;
  fmt[uint_fmt(fmt, line)] = 0 ;
  strerr_warnwsys(file, ":", fmt, ": ", s1, s2) ;
}

static int expand_name (char *out, size_t outmax, char const *pat, int range, unsigned int maj, unsigned int idx, unsigned int min)
{
  size_t w = 0 ;
  for (; *pat ; pat++)
  {
    if (*pat != '%')
    {
      if (w + 1 >= outmax) return 0 ;
      out[w++] = *pat ;
      continue ;
    }
    pat++ ;
    if (*pat == '%')
    {
      if (w + 1 >= outmax) return 0 ;
      out[w++] = '%' ;
    }
    else if (*pat == 'n' || *pat == 'm' || *pat == 'M')
    {
      char fmt[UINT_FMT] ;
      size_t len = uint_fmt(fmt, *pat == 'n' ? idx : *pat == 'm' ? min : maj) ;
      if (*pat != 'M') range = 0 ;
      if (w + len >= outmax) return 0 ;
      memcpy(out + w, fmt, len) ;
      w += len ;
    }
    else return 0 ;
  }
  out[w] = 0 ;
  return !range && mdevd_name_ok(out) ;
}

static int parse_owner (char *s, uid_t *uid, gid_t *gid)
{
  char *colon = strchr(s, ':') ;
  if (colon) *colon++ = 0 ;
  if (*s)
  {
    struct passwd *pw = getpwnam(s) ;
    if (pw) *uid = pw->pw_uid ;
    else if (!uid0_scan(s, uid)) return 0 ;
  }
  if (colon && *colon)
  {
    struct group *gr = getgrnam(colon) ;
    if (gr) *gid = gr->gr_gid ;
    else if (!gid0_scan(colon, gid)) return 0 ;
  }
  return 1 ;
}

static unsigned int split_fields (char *s, char **fields, unsigned int max)
{
  unsigned int n = 0 ;
  for (;;)
  {
    while (*s == ' ' || *s == '\t' || *s == '\r') s++ ;
    if (!*s) break ;
    if (n >= max) return max + 1 ;
    fields[n++] = s ;
    while (*s && *s != ' ' && *s != '\t' && *s != '\r') s++ ;
    if (!*s) break ;
    *s++ = 0 ;
  }
  return n ;
}

static int static_node (char const *file, unsigned int line, char const *name, mode_t type, dev_t dev, mode_t mode, uid_t uid, gid_t gid, unsigned int flags, unsigned int verbosity)
{
  int r = mdevd_node_create(name, type, dev, mode, uid, gid, flags & (MDEVD_NODE_DRYRUN | MDEVD_NODE_CHECKONLY)) ;
  if (r < 0)
  {
    if (errno == EEXIST || errno == EBUSY)
    {
      if (verbosity >= 2) warn_line(file, line, name, " exists and is not the declared node, leaving it alone") ;
      return 1 ;
    }
    if (errno == EPERM)
    {
      if (verbosity >= 2) warnsys_line(file, line, "unable to create ", name) ;
      return 1 ;
    }
    if (verbosity) warnsys_line(file, line, "unable to create ", name) ;
    return 0 ;
  }
  if (r && verbosity >= 3) strerr_warni("created static node ", name) ;
  return 1 ;
}

static int static_dir (char const *file, unsigned int line, char const *name, mode_t mode, uid_t uid, gid_t gid, unsigned int flags, unsigned int verbosity)
{
  struct stat st ;
  if (flags & MDEVD_NODE_CHECKONLY) return 1 ;
  if (flags & MDEVD_NODE_DRYRUN)
  {
    strerr_warni("dry run: mkdir ", name) ;
    return 1 ;
  }
  if (!lstat(name, &st))
  {
    if (!S_ISDIR(st.st_mode) && verbosity) warn_line(file, line, name, " exists and is not a directory") ;
    return 1 ;
  }
  if (!mdevd_mkparents(name) || mkdir(name, 0700) < 0)
  {
    if (errno == EEXIST) return 1 ;
    if (verbosity) warnsys_line(file, line, "unable to mkdir ", name) ;
    return 0 ;
  }
  if ((uid || gid) && chown(name, uid, gid) < 0)
  {
    if (verbosity) warnsys_line(file, line, "unable to chown ", name) ;
    rmdir(name) ;
    return 0 ;
  }
  if (chmod(name, mode) < 0)
  {
    if (verbosity) warnsys_line(file, line, "unable to chmod ", name) ;
    rmdir(name) ;
    return 0 ;
  }
  return 1 ;
}

static int static_link (char const *file, unsigned int line, char const *name, char const *target, unsigned int flags, unsigned int verbosity)
{
  struct stat st ;
  if (flags & MDEVD_NODE_CHECKONLY) return 1 ;
  if (flags & MDEVD_NODE_DRYRUN)
  {
    strerr_warni("dry run: symlink ", name, " -> ", target) ;
    return 1 ;
  }
  if (!lstat(name, &st)) return 1 ;
  if (!mdevd_mkparents(name) || (symlink(target, name) < 0 && errno != EEXIST))
  {
    if (verbosity) warnsys_line(file, line, "unable to symlink ", name) ;
    return 0 ;
  }
  return 1 ;
}

static int static_line (char const *file, unsigned int line, char *s, unsigned int flags, unsigned int verbosity)
{
  char *f[STATIC_FIELDS_MAX] ;
  unsigned int n = split_fields(s, f, STATIC_FIELDS_MAX) ;
  if (!n || f[0][0] == '#') return 1 ;
  if (n > STATIC_FIELDS_MAX || f[0][1]) goto syntax ;

  switch (f[0][0])
  {
    case 'c' :
    case 'b' :
    {
      unsigned int maj, minlo, minhi, mode = 0600, i ;
      uid_t uid = 0 ;
      gid_t gid = 0 ;
      char *dash ;
      int ok = 1 ;
      if (n < 4) goto syntax ;
      if (!uint0_scan(f[2], &maj)) goto syntax ;
      dash = strchr(f[3], '-') ;
      if (dash) *dash++ = 0 ;
      if (!uint0_scan(f[3], &minlo)) goto syntax ;
      if (dash) { if (!uint0_scan(dash, &minhi) || minhi < minlo) goto syntax ; }
      else minhi = minlo ;
      if (minhi - minlo >= STATIC_RANGE_MAX)
      {
        if (verbosity) warn_line(file, line, "minor range too large", "") ;
        return 0 ;
      }
      if (n >= 5 && (!uint0_oscan(f[4], &mode) || mode > 07777)) goto syntax ;
      if (n >= 6 && !parse_owner(f[5], &uid, &gid))
      {
        if (verbosity) warn_line(file, line, "unknown owner ", f[5]) ;
        return 0 ;
      }
      for (i = minlo ; ; i++)
      {
        char name[PATH_MAX] ;
        if (!expand_name(name, PATH_MAX, f[1], minlo != minhi, maj, i - minlo, i))
        {
          if (verbosity) warn_line(file, line, "invalid name ", f[1]) ;
          return 0 ;
        }
        if (!static_node(file, line, name, f[0][0] == 'b' ? S_IFBLK : S_IFCHR, makedev(maj, i), mode, uid, gid, flags, verbosity)) ok = 0 ;
        if (i == minhi) break ;
      }
      return ok ;
    }
    case 'd' :
    {
      unsigned int mode = 0755 ;
      uid_t uid = 0 ;
      gid_t gid = 0 ;
      if (n < 2 || n > 4) goto syntax ;
      if (!mdevd_name_ok(f[1])) goto badname ;
      if (n >= 3 && (!uint0_oscan(f[2], &mode) || mode > 07777)) goto syntax ;
      if (n >= 4 && !parse_owner(f[3], &uid, &gid))
      {
        if (verbosity) warn_line(file, line, "unknown owner ", f[3]) ;
        return 0 ;
      }
      return static_dir(file, line, f[1], mode, uid, gid, flags, verbosity) ;
    }
    case 'l' :
      if (n != 3) goto syntax ;
      if (!mdevd_name_ok(f[1])) goto badname ;
      return static_link(file, line, f[1], f[2], flags, verbosity) ;
    default : break ;
  }

 syntax:
  if (verbosity) warn_line(file, line, "syntax error, ignoring line", "") ;
  return 0 ;
 badname:
  if (verbosity) warn_line(file, line, "invalid name ", f[1]) ;
  return 0 ;
}

static unsigned int foreach_line (char const *file, unsigned int flags, unsigned int verbosity, int (*f)(char const *, unsigned int, char *, unsigned int, unsigned int), int quiet_enoent)
{
  stralloc sa = STRALLOC_ZERO ;
  unsigned int errs = 0 ;
  unsigned int line = 1 ;
  size_t pos = 0 ;
  if (!openslurpclose(&sa, file))
  {
    int e = errno ;
    stralloc_free(&sa) ;
    if (e == ENOENT && quiet_enoent)
    {
      if (verbosity >= 2) strerr_warnwu("read ", file, ": ", "file not found") ;
      return 0 ;
    }
    errno = e ;
    if (verbosity) strerr_warnwusys("read ", file) ;
    return 1 ;
  }
  if (!stralloc_0(&sa))
  {
    stralloc_free(&sa) ;
    if (verbosity) strerr_warnwusys("read ", file) ;
    return 1 ;
  }
  while (pos < sa.len - 1)
  {
    char *s = sa.s + pos ;
    char *nl = strchr(s, '\n') ;
    if (nl) *nl = 0 ;
    pos += strlen(s) + 1 ;
    if (!(*f)(file, line++, s, flags, verbosity)) errs++ ;
  }
  stralloc_free(&sa) ;
  return errs ;
}

static int conf_filter (struct dirent const *d)
{
  size_t n ;
  if (d->d_name[0] == '.') return 0 ;
  n = strlen(d->d_name) ;
  return n > 5 && !strcmp(d->d_name + n - 5, ".conf") ;
}

unsigned int mdevd_static_load (char const *file, unsigned int flags, unsigned int verbosity)
{
  struct stat st ;
  if (!stat(file, &st) && S_ISDIR(st.st_mode))
  {
    struct dirent **list = 0 ;
    int n = scandir(file, &list, &conf_filter, &alphasort) ;
    unsigned int errs = 0 ;
    size_t dlen = strlen(file) ;
    int i ;
    if (n < 0)
    {
      if (verbosity) strerr_warnwusys("scan directory ", file) ;
      return 1 ;
    }
    for (i = 0 ; i < n ; i++)
    {
      size_t flen = strlen(list[i]->d_name) ;
      if (dlen + flen + 2 < PATH_MAX)
      {
        char full[PATH_MAX] ;
        memcpy(full, file, dlen) ;
        full[dlen] = '/' ;
        memcpy(full + dlen + 1, list[i]->d_name, flen + 1) ;
        errs += foreach_line(full, flags, verbosity, &static_line, 0) ;
      }
      else
      {
        if (verbosity) strerr_warnw("configuration path too long: ", file, "/", list[i]->d_name) ;
        errs++ ;
      }
      free(list[i]) ;
    }
    free(list) ;
    return errs ;
  }
  return foreach_line(file, flags, verbosity, &static_line, 0) ;
}


 /*
    modules.devname, as generated by depmod:
      MODULE DEVNAME TYPEMAJOR:MINOR
    e.g. "fuse fuse c10:229". Nodes are created 0600 root:root,
    exactly as kmod static-nodes + systemd-tmpfiles would do;
    systemd-udevd later applies the static_node= permissions.
 */

static int devname_line (char const *file, unsigned int line, char *s, unsigned int flags, unsigned int verbosity)
{
  char *f[4] ;
  unsigned int maj, min ;
  char *colon ;
  unsigned int n = split_fields(s, f, 3) ;
  if (!n || f[0][0] == '#') return 1 ;
  if (n != 3 || (f[2][0] != 'c' && f[2][0] != 'b')) goto syntax ;
  colon = strchr(f[2] + 1, ':') ;
  if (!colon) goto syntax ;
  *colon++ = 0 ;
  if (!uint0_scan(f[2] + 1, &maj) || !uint0_scan(colon, &min)) goto syntax ;
  if (!mdevd_name_ok(f[1]))
  {
    if (verbosity) warn_line(file, line, "invalid name ", f[1]) ;
    return 0 ;
  }
  return static_node(file, line, f[1], f[2][0] == 'b' ? S_IFBLK : S_IFCHR, makedev(maj, min), 0600, 0, 0, flags, verbosity) ;

 syntax:
  if (verbosity) warn_line(file, line, "syntax error, ignoring line", "") ;
  return 0 ;
}

unsigned int mdevd_devname_load (char const *file, unsigned int flags, unsigned int verbosity, int optional)
{
  return foreach_line(file, flags, verbosity, &devname_line, optional) ;
}

char const *mdevd_devname_default (char *buf, size_t max)
{
  static char const *const bases[2] = { "/lib/modules/", "/usr/lib/modules/" } ;
  struct utsname uts ;
  unsigned int i = 0 ;
  if (uname(&uts) < 0) return 0 ;
  for (; i < 2 ; i++)
  {
    size_t blen = strlen(bases[i]) ;
    size_t rlen = strlen(uts.release) ;
    if (blen + rlen + 17 > max) return (errno = ENAMETOOLONG, (char const *)0) ;
    memcpy(buf, bases[i], blen) ;
    memcpy(buf + blen, uts.release, rlen) ;
    memcpy(buf + blen + rlen, "/modules.devname", 17) ;
    if (!access(buf, F_OK)) break ;
  }
  if (i >= 2)  /* report the canonical path */
  {
    size_t rlen = strlen(uts.release) ;
    memcpy(buf, bases[0], 13) ;
    memcpy(buf + 13, uts.release, rlen) ;
    memcpy(buf + 13 + rlen, "/modules.devname", 17) ;
  }
  return buf ;
}
