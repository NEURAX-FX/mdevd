/* ISC license. */

#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <limits.h>

#include <skalibs/djbunix.h>

#include "mdevd-internal.h"

 /*
    Build an "add" uevent for a device from its sysfs directory, the
    way the kernel would have sent it, without asking the kernel to
    send anything. Used to populate /dev at startup when sysfs is
    read-only (containers) or when no uevent replay is wanted.

    kind is "char" or "block", name is "MAJOR:MINOR", i.e. an entry
    of slashsys/dev/kind.
 */

static int ev_add (struct uevent_s *ev, char const *a, char const *b, size_t blen)
{
  size_t alen = strlen(a) ;
  if (ev->varn >= UEVENT_MAX_VARS || ev->len + alen + blen + 1 > UEVENT_MAX_SIZE) return 0 ;
  ev->vars[ev->varn++] = ev->len ;
  memcpy(ev->buf + ev->len, a, alen) ;
  memcpy(ev->buf + ev->len + alen, b, blen) ;
  ev->len += alen + blen ;
  ev->buf[ev->len++] = 0 ;
  return 1 ;
}

int mdevd_uevent_sysfs (struct uevent_s *ev, char const *slashsys, char const *kind, char const *name)
{
  size_t slen = strlen(slashsys) ;
  size_t klen = strlen(kind) ;
  size_t nlen = strlen(name) ;
  size_t dplen ;
  ssize_t r ;
  char const *rel ;
  char subsys[PATH_MAX] ;
  char path[PATH_MAX + 16] ;
  char devpath[PATH_MAX] ;
  char ubuf[UEVENT_MAX_SIZE] ;

  if (slen + klen + nlen + 7 >= PATH_MAX) return (errno = ENAMETOOLONG, 0) ;
  memcpy(path, slashsys, slen) ;
  memcpy(path + slen, "/dev/", 5) ;
  memcpy(path + slen + 5, kind, klen) ;
  path[slen + 5 + klen] = '/' ;
  memcpy(path + slen + 6 + klen, name, nlen + 1) ;
  r = readlink(path, devpath + 1, PATH_MAX - 2) ;
  if (r < 0) return 0 ;
  if (r == PATH_MAX - 2) return (errno = ENAMETOOLONG, 0) ;
  devpath[r + 1] = 0 ;

 /* "../../devices/xxx" -> "/devices/xxx" */
  rel = devpath + 1 ;
  while (!strncmp(rel, "../", 3)) rel += 3 ;
  if (strncmp(rel, "devices/", 8) || !mdevd_name_ok(rel)) return (errno = EINVAL, 0) ;
  dplen = strlen(rel) ;
  memmove(devpath + 1, rel, dplen + 1) ;
  devpath[0] = '/' ;
  dplen++ ;
  if (slen + dplen + 11 >= sizeof(path)) return (errno = ENAMETOOLONG, 0) ;

  memcpy(path, slashsys, slen) ;
  memcpy(path + slen, devpath, dplen) ;
  memcpy(path + slen + dplen, "/uevent", 8) ;
  r = openreadnclose(path, ubuf, UEVENT_MAX_SIZE - 1) ;
  if (r < 0) return 0 ;
  if (r == UEVENT_MAX_SIZE - 1) return (errno = ENOBUFS, 0) ;
  ubuf[r] = 0 ;

  memcpy(path + slen + dplen, "/subsystem", 11) ;
  r = readlink(path, subsys, PATH_MAX - 1) ;
  if (r > 0)
  {
    char *p ;
    subsys[r] = 0 ;
    p = strrchr(subsys, '/') ;
    if (p) memmove(subsys, p + 1, strlen(p + 1) + 1) ;
  }
  else if (!strcmp(kind, "block")) memcpy(subsys, "block", 6) ;
  else subsys[0] = 0 ;

  ev->len = 0 ;
  ev->varn = 0 ;
  if (!ev_add(ev, "add@", devpath, dplen)
   || !ev_add(ev, "ACTION=add", "", 0)
   || !ev_add(ev, "DEVPATH=", devpath, dplen)
   || (subsys[0] && !ev_add(ev, "SUBSYSTEM=", subsys, strlen(subsys))))
    return (errno = ENOBUFS, 0) ;
  {
    char *s = ubuf ;
    while (*s)
    {
      char *nl = strchr(s, '\n') ;
      size_t len = nl ? (size_t)(nl - s) : strlen(s) ;
      if (len && memchr(s, '=', len) && !ev_add(ev, "", s, len)) return (errno = ENOBUFS, 0) ;
      s += len ;
      if (*s) s++ ;
    }
  }
  return 1 ;
}
