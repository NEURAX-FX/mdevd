/* ISC license. */

#include <sys/stat.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>

#include <skalibs/sgetopt.h>
#include <skalibs/types.h>
#include <skalibs/strerr.h>
#include <skalibs/direntry.h>
#include <skalibs/djbunix.h>

#include "mdevd-internal.h"

#define USAGE "mdevd-coldplug [ -v verbosity ] [ -s slashsys ] [ -O nlgroup ] [ -b kbufsz ]"
#define dieusage() strerr_dieusage(100, USAGE)

struct trigger_s
{
  unsigned int verbosity ;
  int sync ;
  char subsystem[NAME_MAX + 1] ;
  char mdev[NAME_MAX + 1] ;
  char path[PATH_MAX] ;
} ;

static int missing (int e)
{
  return e == ENOENT || e == ENOTDIR ;
}

static void scan_subdir (int fdat, char const *pathat, char const *list, char const *subsystem, struct trigger_s *last)
{
  DIR *dir ;
  int fdlist = openat(fdat, list, O_RDONLY | O_DIRECTORY) ;
  if (fdlist < 0)
  {
    if (!missing(errno) && errno != EACCES && errno != EPERM)
      strerr_diefu4sys(111, "open ", pathat, "/", list) ;
    if (last->verbosity >= (missing(errno) ? 2u : 1u))
      strerr_warnwu4sys("open ", pathat, "/", list) ;
    return ;
  }
  dir = fdopendir(fdlist) ;
  if (!dir) strerr_diefu4sys(111, "fdopendir ", pathat, "/", list) ;
  for (;;)
  {
    direntry *d ;
    errno = 0 ;
    d = readdir(dir) ;
    if (!d)
    {
      if (errno) strerr_diefu4sys(111, "readdir ", pathat, "/", list) ;
      break ;
    }
    if (d->d_name[0] == '.') continue ;
    {
      int fd ;
      ssize_t n ;
      size_t dlen = strlen(d->d_name) ;
      char fn[dlen + 8] ;
      memcpy(fn, d->d_name, dlen) ;
      memcpy(fn + dlen, "/uevent", 8) ;
      fd = openat(fdlist, fn, O_WRONLY) ;
      if (fd < 0)
      {
        if (last->verbosity >= (missing(errno) ? 2u : 1u))
          strerr_warnwu6sys("open ", pathat, "/", list, "/", fn) ;
        continue ;
      }
      do n = write(fd, "add\n", 4) ;
      while (n < 0 && errno == EINTR) ;
      if (n != 4)
      {
        if (n >= 0) errno = EIO ;
        if (last->verbosity) strerr_warnwu6sys("write to ", pathat, "/", list, "/", fn) ;
      }
      else if (last->sync)
      {
        int len = snprintf(last->path, sizeof last->path, "%s/%s/%s", pathat, list, d->d_name) ;
        if (len < 0 || (size_t)len >= sizeof last->path) last->path[0] = 0 ;
        memcpy(last->mdev, d->d_name, dlen + 1) ;
        memcpy(last->subsystem, subsystem, strlen(subsystem) + 1) ;
      }
      close(fd) ;
    }
  }
  dir_close(dir) ;
}

static int scan_dir (char const *path, int add_devices, struct trigger_s *last)
{
  DIR *dir ;
  int fdpath = open2(path, O_RDONLY | O_DIRECTORY) ;
  if (fdpath < 0)
  {
    if (!missing(errno)) strerr_diefu2sys(111, "open ", path) ;
    return 0 ;
  }
  dir = fdopendir(fdpath) ;
  if (!dir) strerr_diefu2sys(111, "fdopendir ", path) ;
  for (;;)
  {
    direntry *d ;
    errno = 0 ;
    d = readdir(dir) ;
    if (!d)
    {
      if (errno) strerr_diefu2sys(111, "readdir ", path) ;
      break ;
    }
    if (d->d_name[0] == '.') continue ;
    if (add_devices)
    {
      size_t dlen = strlen(d->d_name) ;
      char fn[dlen + 9] ;
      memcpy(fn, d->d_name, dlen) ;
      memcpy(fn + dlen, "/devices", 9) ;
      scan_subdir(fdpath, path, fn, d->d_name, last) ;
    }
    else scan_subdir(fdpath, path, d->d_name, d->d_name, last) ;
  }
  dir_close(dir) ;
  return 1 ;
}


int main (int argc, char const *const *argv)
{
  char const *slashsys = "/sys" ;
  struct trigger_s last = { .verbosity = 1 } ;
  unsigned int nlgroup = 0 ;
  unsigned int kbufsz = 1048576 ;
  int nlfd = -1 ;
  PROG = "mdevd-coldplug" ;
  {
    subgetopt l = SUBGETOPT_ZERO ;
    for (;;)
    {
      int opt = subgetopt_r(argc, argv, "v:s:O:b:", &l) ;
      if (opt == -1) break ;
      switch (opt)
      {
        case 'v' : if (!uint0_scan(l.arg, &last.verbosity)) dieusage() ; break ;
        case 's' : if (l.arg[0] != '/') dieusage() ; slashsys = l.arg ; break ;
        case 'O' : if (!uint0_scan(l.arg, &nlgroup)) dieusage() ; break ;
        case 'b' : if (!uint0_scan(l.arg, &kbufsz)) dieusage() ; break ;
        default : dieusage() ;
      }
    }
    if (argc != l.ind) dieusage() ;
  }

  nlgroup &= ~1 ;
  if (nlgroup)
  {
    nlfd = mdevd_netlink_init(nlgroup, kbufsz) ;
    if (nlfd == -1)
      strerr_diefu1sys(111, "init netlink") ;
    if (ndelay_off(nlfd) == -1)
      strerr_diefu1sys(111, "make netlink socket blocking") ;
    last.sync = 1 ;
  }

 /* Trigger the uevents */
  {
    size_t slashsyslen = strlen(slashsys) ;
    if (slashsyslen >= PATH_MAX - sizeof("/subsystem")) dieusage() ;
    char fn[slashsyslen + 11] ;
    memcpy(fn, slashsys, slashsyslen) ;
    memcpy(fn + slashsyslen, "/subsystem", 11) ;
    if (!scan_dir(fn, 1, &last))
    {
      memcpy(fn + slashsyslen + 1, "class", 6) ;
      if (!scan_dir(fn, 0, &last)) strerr_diefu2sys(111, "open ", fn) ;
      memcpy(fn + slashsyslen + 1, "bus", 4) ;
      if (!scan_dir(fn, 1, &last)) strerr_diefu2sys(111, "open ", fn) ;
    }
  }

 /* Wait for the last triggered uevent to be processed */
  if (last.mdev[0])
  {
    char root[PATH_MAX] ;
    char path[PATH_MAX] ;
    char const *devpath = 0 ;
    struct uevent_s event ;

   /* The kernel path identifies the device even if its listing name or subsystem differs. */
    if (last.path[0] && realpath(slashsys, root) && realpath(last.path, path))
    {
      size_t len = root[1] ? strlen(root) : 0 ;
      if (!strncmp(path, root, len) && !strncmp(path + len, "/devices/", 9))
        devpath = path + len ;
    }
    for (;;) if (mdevd_uevent_read(nlfd, &event, 0, last.verbosity))
    {
      char const *action = mdevd_uevent_getvar(&event, "ACTION") ;
      char const *subsystem = mdevd_uevent_getvar(&event, "SUBSYSTEM") ;
      char const *path = mdevd_uevent_getvar(&event, "DEVPATH") ;
      if (!action || strcmp(action, "add") || !subsystem || !*subsystem || !path || path[0] != '/') continue ;
      if (devpath ? !strcmp(path, devpath) :
          !strcmp(subsystem, last.subsystem) && !strcmp(strrchr(path, '/') + 1, last.mdev)) break ;
    }
  }

  return 0 ;
}
