/* ISC license. */

#ifndef MDEVD_INTERNAL_H
#define MDEVD_INTERNAL_H

#define UEVENT_MAX_VARS 63
#define UEVENT_MAX_SIZE 8192

#include <sys/types.h>
#include <stdint.h>
#include <limits.h>

struct uevent_s
{
  unsigned short len ;
  unsigned short varn ;
  unsigned short vars[UEVENT_MAX_VARS + 1] ;
  char buf[UEVENT_MAX_SIZE + PATH_MAX + 5] ;
} ;
#define UEVENT_ZERO { .len = 0, .varn = 0 }

extern int mdevd_netlink_init (unsigned int, unsigned int) ;
extern int mdevd_uevent_read (int, struct uevent_s *, uint32_t, unsigned int) ;
extern char const *mdevd_uevent_getvar (struct uevent_s const *, char const *) ;


 /* Device node primitives (mdevd_node.c) */

#define MDEVD_NODE_DRYRUN 0x01     /* only print what would be done */
#define MDEVD_NODE_CHECKONLY 0x02  /* validate syntax only, do not touch filesystem or print */

extern int mdevd_name_ok (char const *) ;
extern int mdevd_mkparents (char const *) ;
extern int mdevd_node_check (char const *, mode_t, dev_t) ;
extern int mdevd_node_create (char const *, mode_t, dev_t, mode_t, uid_t, gid_t, unsigned int) ;
extern int mdevd_node_remove (char const *, mode_t, dev_t, unsigned int) ;
extern void mdevd_rmparents (char const *) ;


 /* Static node declarations and modules.devname (mdevd_static.c) */

extern unsigned int mdevd_static_load (char const *, unsigned int, unsigned int) ;
extern unsigned int mdevd_devname_load (char const *, unsigned int, unsigned int, int) ;
extern char const *mdevd_devname_default (char *, size_t) ;


 /* SEQNUM barrier file (mdevd_seqfile.c) */

extern int mdevd_seqfile_write (char const *, uint64_t, pid_t) ;
extern int mdevd_seqfile_read (char const *, uint64_t *, pid_t *) ;


 /* Synthesizing an "add" uevent from sysfs (mdevd_uevent_sysfs.c) */

extern int mdevd_uevent_sysfs (struct uevent_s *, char const *, char const *, char const *) ;

#endif
