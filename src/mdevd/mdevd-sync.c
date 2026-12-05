/* ISC license. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/inotify.h>
#include <sys/sysmacros.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <limits.h>
#include <time.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <skalibs/sgetopt.h>
#include <skalibs/strerr.h>
#include <skalibs/types.h>

#include "mdevd-internal.h"

#define USAGE "mdevd-sync [ -q seqfile ] [ -t milliseconds ] [ -d slashdev ] [ -s slashsys ] [ -F ]"
#define dieusage() strerr_dieusage(100, USAGE)

enum sync_result
{
  SYNC_WAITING,
  SYNC_READY,
  SYNC_MISSING,
  SYNC_TIMEOUT,
  SYNC_UNAVAILABLE,
  SYNC_FALLBACK,
  SYNC_ERROR,
  SYNC_IGNORED
} ;

struct sync_event
{
  char const *name ;
  char const *subsystem ;
  uint64_t seq ;
  mode_t type ;
  dev_t dev ;
} ;

static int result (enum sync_result r)
{
  static char const *const names[] =
  {
    [SYNC_READY] = "ready",
    [SYNC_MISSING] = "missing",
    [SYNC_TIMEOUT] = "timeout",
    [SYNC_UNAVAILABLE] = "unavailable",
    [SYNC_FALLBACK] = "fallback",
    [SYNC_ERROR] = "error",
    [SYNC_IGNORED] = "ignored"
  } ;
  printf("MDEVD_SYNC=%s\n", names[r]) ;
  return 0 ;
}

static int absolute (char const *s)
{
  return s[0] == '/' && strlen(s) < PATH_MAX ;
}

static int read_event (struct sync_event *event, char *node, char const *slashdev)
{
  char const *s = getenv("ACTION") ;
  unsigned int maj, min ;
  size_t n, len ;
  if (!s || (strcmp(s, "add") && strcmp(s, "change"))) return 0 ;
  s = getenv("SEQNUM") ;
  if (!s || !uint640_scan(s, &event->seq)) return 0 ;
  s = getenv("MAJOR") ;
  if (!s || !uint0_scan(s, &maj)) return 0 ;
  s = getenv("MINOR") ;
  if (!s || !uint0_scan(s, &min)) return 0 ;
  event->subsystem = getenv("SUBSYSTEM") ;
  if (!event->subsystem || !mdevd_name_ok(event->subsystem) || strchr(event->subsystem, '/')) return 0 ;
  event->type = !strcmp(event->subsystem, "block") ? S_IFBLK : S_IFCHR ;
  event->dev = makedev(maj, min) ;
  if (major(event->dev) != maj || minor(event->dev) != min) return 0 ;

  s = getenv("DEVNAME") ;
  if (!s) return 0 ;
  n = strlen(slashdev) ;
  while (n && slashdev[n - 1] == '/') n-- ;
  if (s[0] == '/')
  {
    if (strncmp(s, slashdev, n) || s[n] != '/') return 0 ;
    s += n + 1 ;
  }
  if (!mdevd_name_ok(s)) return 0 ;
  len = strlen(s) ;
  if (n + len + 2 > PATH_MAX) return 0 ;
  event->name = s ;
  memcpy(node, slashdev, n) ;
  node[n] = '/' ;
  memcpy(node + n + 1, s, len + 1) ;
  return 1 ;
}

static int mono_ms (uint64_t *ms)
{
  struct timespec ts ;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) return 0 ;
  *ms = (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 ;
  return 1 ;
}

static enum sync_result check_node (char const *node, struct sync_event const *event)
{
  int r = mdevd_node_check(node, event->type, event->dev) ;
  return r > 0 ? SYNC_READY : !r || errno == EEXIST ? SYNC_MISSING : SYNC_ERROR ;
}

static enum sync_result sync_check (char const *seqfile, char const *node, struct sync_event const *event)
{
  uint64_t barrier ;
  pid_t daemonpid ;
  enum sync_result status = check_node(node, event) ;
  int r ;
  if (status != SYNC_MISSING) return status ;
  r = mdevd_seqfile_read(seqfile, &barrier, &daemonpid) ;
  if (r < 0) return SYNC_ERROR ;
  if (!r) return SYNC_UNAVAILABLE ;
  /* The node may have been published between the first check and the read. */
  if (barrier >= event->seq) return check_node(node, event) ;
  if (kill(daemonpid, 0) < 0 && errno != EPERM)
    return errno == ESRCH ? SYNC_UNAVAILABLE : SYNC_ERROR ;
  return SYNC_WAITING ;
}

static int watch_parent (int fd, char const *path)
{
  size_t n = strrchr(path, '/') - path + 1 ;
  char parent[n + 1] ;
  memcpy(parent, path, n) ;
  parent[n] = 0 ;
  return inotify_add_watch(fd, parent, IN_ONLYDIR | IN_MOVED_TO | IN_DELETE) ;
}

static enum sync_result wait_for_node (char const *seqfile, char const *node, struct sync_event const *event, unsigned int timeout)
{
  enum sync_result status = sync_check(seqfile, node, event) ;
  struct pollfd p = { .events = POLLIN } ;
  uint64_t deadline ;
  int watched ;
  if (status != SYNC_WAITING) return status ;
  if (!timeout) return SYNC_TIMEOUT ;
  if (!mono_ms(&deadline)) return SYNC_ERROR ;
  deadline += timeout ;
  p.fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK) ;
  if (p.fd < 0) return SYNC_ERROR ;
  watched = watch_parent(p.fd, seqfile) >= 0 ;

  /* Recheck after installing the watch so an intervening rename cannot be lost. */
  for (;;)
  {
    uint64_t now, left ;
    int r ;
    status = sync_check(seqfile, node, event) ;
    if (status != SYNC_WAITING) break ;
    if (!watched || !mono_ms(&now)) { status = SYNC_ERROR ; break ; }
    if (now >= deadline) { status = SYNC_TIMEOUT ; break ; }
    left = deadline - now ;
    /* Recheck daemon liveness and node readiness even without a rename. */
    r = poll(&p, 1, left > 50 ? 50 : (int)left) ;
    if (r > 0 && p.revents == POLLIN)
    {
      char buf[4096] ;
      if (read(p.fd, buf, sizeof buf) >= 0 || errno == EINTR || errno == EAGAIN) continue ;
    }
    else if (!r || (r < 0 && errno == EINTR)) continue ;
    status = SYNC_ERROR ;
    break ;
  }
  close(p.fd) ;
  return status ;
}

static enum sync_result fallback (char const *slashsys, char const *seqfile, char const *node, struct sync_event const *event, enum sync_result before)
{
  struct uevent_s sys = UEVENT_ZERO ;
  char number[2 * UINT_FMT + 1] ;
  char const *s ;
  unsigned int maj = major(event->dev), min = minor(event->dev), n ;
  size_t len ;
  enum sync_result status ;
  int r = mdevd_node_check(node, event->type, event->dev) ;
  if (r > 0) return SYNC_READY ;
  if (r < 0) return errno == EEXIST ? before : SYNC_ERROR ;

  len = uint_fmt(number, maj) ;
  number[len++] = ':' ;
  len += uint_fmt(number + len, min) ;
  number[len] = 0 ;
  if (!mdevd_uevent_sysfs(&sys, slashsys, event->type == S_IFBLK ? "block" : "char", number))
    return errno == ENOENT || errno == ENOTDIR || errno == ENODEV ? before : SYNC_ERROR ;
  s = mdevd_uevent_getvar(&sys, "DEVNAME") ;
  if (!s || strcmp(s, event->name)) return before ;
  s = mdevd_uevent_getvar(&sys, "SUBSYSTEM") ;
  if (!s || strcmp(s, event->subsystem)) return before ;
  s = mdevd_uevent_getvar(&sys, "MAJOR") ;
  if (!s || !uint0_scan(s, &n) || n != maj) return before ;
  s = mdevd_uevent_getvar(&sys, "MINOR") ;
  if (!s || !uint0_scan(s, &n) || n != min) return before ;

  /* The daemon may have advanced while we were checking sysfs. */
  status = sync_check(seqfile, node, event) ;
  if (status != SYNC_UNAVAILABLE && status != SYNC_WAITING) return status ;
  if (status == SYNC_WAITING && before == SYNC_UNAVAILABLE) return before ;
  umask(0) ;
  r = mdevd_node_create(node, event->type, event->dev, 0600, 0, 0, 0) ;
  if (r < 0) return errno == EEXIST ? before : SYNC_ERROR ;
  return r ? SYNC_FALLBACK : SYNC_READY ;
}

int main (int argc, char const *const *argv)
{
  char const *seqfile = "/run/mdevd/seq" ;
  char const *slashdev = "/dev" ;
  char const *slashsys = "/sys" ;
  unsigned int timeout = 500 ;
  int force = 0 ;
  struct sync_event event ;
  char node[PATH_MAX] ;
  enum sync_result status ;
  PROG = "mdevd-sync" ;
  {
    subgetopt l = SUBGETOPT_ZERO ;
    for (;;)
    {
      int opt = subgetopt_r(argc, argv, "q:t:d:s:F", &l) ;
      if (opt == -1) break ;
      switch (opt)
      {
        case 'q' : if (!absolute(l.arg)) dieusage() ; seqfile = l.arg ; break ;
        case 't' : if (!uint0_scan(l.arg, &timeout)) dieusage() ; break ;
        case 'd' : if (!absolute(l.arg)) dieusage() ; slashdev = l.arg ; break ;
        case 's' : if (!absolute(l.arg)) dieusage() ; slashsys = l.arg ; break ;
        case 'F' : force = 1 ; break ;
        default : dieusage() ;
      }
    }
    if (argc != l.ind) dieusage() ;
  }

  if (!read_event(&event, node, slashdev)) return result(SYNC_IGNORED) ;
  status = wait_for_node(seqfile, node, &event, timeout) ;
  if (force && (status == SYNC_TIMEOUT || status == SYNC_UNAVAILABLE))
    status = fallback(slashsys, seqfile, node, &event, status) ;
  return result(status) ;
}
