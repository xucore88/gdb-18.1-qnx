/* Machine independent support for QNX Neutrino /proc (process file system)
   for GDB.  Written by Colin Burgess at QNX Software Systems Limited.

   Copyright (C) 2003-2023 Free Software Foundation, Inc.

   Contributed by QNX Software Systems Ltd.

   This file is part of GDB.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.  */


#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/debug.h>
#include <sys/procfs.h>
#include <sys/neutrino.h>
#include <sys/syspage.h>
#include <dirent.h>
#include <ctype.h>
#include <pwd.h>
#include <sys/netmgr.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <algorithm>
#include <limits>
#include <vector>
#include <map>

#include "gdbcore.h"
#include "inferior.h"
#include "target.h"
#include "objfiles.h"
#include "gdbthread.h"
#include "nto-tdep.h"
#include "command.h"
#include "regcache.h"
#include "solib.h"
#include "inf-child.h"
#include "exec.h"
#include "gdbsupport/filestuff.h"
#include "gdbsupport/scoped_fd.h"
#include "gdbsupport/xml-utils.h"
#include "gdbsupport/event-pipe.h"
#include "gdbsupport/event-loop.h"
#include "gdbsupport/common-inferior.h"
#include "gdbsupport/gdb_tilde_expand.h"
#include "inf-loop.h"
#include "event-top.h"
#include "extract-store-integer.h"
#include "tracepoint.h"
#include "infrun.h"

#define NULL_PID		0
#define _DEBUG_FLAG_TRACE	(_DEBUG_FLAG_TRACE_EXEC|_DEBUG_FLAG_TRACE_RD|\
		_DEBUG_FLAG_TRACE_WR|_DEBUG_FLAG_TRACE_MODIFY)

int ctl_fd;

static sighandler_t ofunc;

static procfs_run run;

/* Scheduler-locking state.  QNX has no procfs "resume one thread"
   operation for continue, but DCMD_PROC_THREADCTL with
   _NTO_TCTL_ONE_THREAD_HOLD/_NTO_TCTL_ONE_THREAD_CONT can freeze and
   unfreeze individual threads.  */
static std::vector<pthread_t> nto_held_threads;

/* Active execution breakpoints, used to emulate a breakpoint hit when
   execution is resumed directly at a breakpoint address (for example
   during an inferior call or "jump").  The QNX kernel does not report
   an execution breakpoint at the initial PC of a resume.  */
static std::map<CORE_ADDR, int> nto_exec_breakpoints;

/* Set once the inferior has been reported as exited or terminated by a
   fatal signal.  GDB may still try to remove internal breakpoints after
   that point; QNX procfs can no longer update them, and such failures
   are expected rather than errors.  */
static bool nto_process_exited;
static bool nto_pending_bp_stop = false;
static ptid_t nto_pending_bp_ptid;

/* True if the current stop request came from an explicit interrupt
   (Ctrl-C) rather than from attach/initial setup.  */
static bool nto_interrupt_requested = false;

/* True if the next requested stop came from target_stop() (for example
   an inferior-call timeout) and should be reported as a quiet stop.  */
static bool nto_quiet_stop_requested = false;

/* True once the current debug stop event has been reported to GDB.
   Procfs STATUS keeps returning the last stop reason until the thread
   is resumed, so async WNOHANG polling must not report it twice.  */
static bool nto_stop_consumed = true;

/* Signal explicitly passed to the inferior on the last resume.  QNX
   procfs reports a process killed by a signal as a plain termination
   with what == 0, so remember the requested signal to recover signal
   termination status.  */
static enum gdb_signal nto_last_passed_signal = GDB_SIGNAL_0;

/* Event pipe used to wake GDB's event loop from the QNX debug event
   signal handler when the target runs asynchronously.  */
static event_pipe nto_event_pipe;

static void
nto_async_sigusr1_handler (int signo)
{
  int saved_errno = errno;

  if (nto_event_pipe.is_open ())
    nto_event_pipe.mark ();

  errno = saved_errno;
}

static void
nto_async_event_handler (int error, gdb_client_data client_data)
{
  inferior_event_handler (INF_REG_EVENT);
}

static int
nto_threadctl_cmd (pthread_t tid, int cmd)
{
  procfs_threadctl tctl;

  memset (&tctl, 0, sizeof (tctl));
  tctl.tid = tid;
  tctl.cmd = cmd;
  return devctl (ctl_fd, DCMD_PROC_THREADCTL, &tctl, sizeof (tctl), NULL);
}

static void
nto_release_held_threads (void)
{
  for (pthread_t tid : nto_held_threads)
    nto_threadctl_cmd (tid, _NTO_TCTL_ONE_THREAD_CONT);
  nto_held_threads.clear ();
}

static void
nto_hold_other_threads (pthread_t exempt_tid)
{
  nto_release_held_threads ();

  auto &tl = current_inferior ()->thread_list;
  for (thread_info &ti : tl)
    {
      pthread_t tid = ti.ptid.tid ();
      if (tid == 0 || tid == exempt_tid || ti.state () == THREAD_EXITED)
	continue;
      if (nto_threadctl_cmd (tid, _NTO_TCTL_ONE_THREAD_HOLD) == EOK)
	nto_held_threads.push_back (tid);
    }
}

/* Create the "native" and "procfs" targets.  */

struct nto_procfs_target : public inf_child_target
{
  void open (const char *arg, int from_tty);

  void attach (const char *, int) override;

  void post_attach (int) override;

  void detach (inferior *, int) override;

  void resume (ptid_t, int, enum gdb_signal) override;

  ptid_t wait (ptid_t, struct target_waitstatus *, target_wait_flags) override;

  void fetch_registers (struct regcache *, int) override;
  void store_registers (struct regcache *, int) override;

  enum target_xfer_status xfer_partial (enum target_object object,
					const char *annex,
					gdb_byte *readbuf,
					const gdb_byte *writebuf,
					ULONGEST offset, ULONGEST len,
					ULONGEST *xfered_len) override;

  void files_info () override;

  int insert_breakpoint (struct gdbarch *, struct bp_target_info *) override;

  int remove_breakpoint (struct gdbarch *, struct bp_target_info *,
			 enum remove_bp_reason) override;

  int can_use_hw_breakpoint (enum bptype, int, int) override;

  int insert_hw_breakpoint (struct gdbarch *, struct bp_target_info *) override;

  int remove_hw_breakpoint (struct gdbarch *, struct bp_target_info *) override;

  int region_ok_for_hw_watchpoint (CORE_ADDR, int) override;

  int insert_watchpoint (CORE_ADDR, int, enum target_hw_bp_type,
			 struct expression *) override;

  int remove_watchpoint (CORE_ADDR, int, enum target_hw_bp_type,
			 struct expression *) override;

  bool stopped_by_watchpoint () override;

  void kill () override;

  void create_inferior (const char *, const std::string &,
			char **, int) override;

  void mourn_inferior () override;

  void pass_signals (gdb::array_view<const unsigned char>) override;

  bool thread_alive (ptid_t ptid) override;

  void update_thread_list () override;

  bool can_run () override;

  std::string pid_to_str (ptid_t) override;

  void interrupt () override;

  void stop (ptid_t) override;

  const char *extra_thread_info (struct thread_info *) override;

  const char *thread_name (struct thread_info *) override;

  const char *pid_to_exec_file (int pid) override;

  bool info_proc (const char *, enum info_proc_what) override;

  std::vector<static_tracepoint_marker>
    static_tracepoint_markers_by_strid (const char *id) override;

  const struct target_desc *read_description () override;

  bool supports_disable_randomization () override
  { return true; }

  thread_control_capabilities get_thread_control_capabilities () override
  { return tc_schedlock; }

  /* do_attach stops the process synchronously with DCMD_PROC_STOP, so
     there is no asynchronous initial stop to wait for after attach.  */
  bool attach_no_wait () override
  { return true; }

  bool can_async_p () override
  { return true; }

  bool is_async_p () override
  { return nto_event_pipe.is_open (); }

  int async_wait_fd () override
  { return nto_event_pipe.event_fd (); }

  void async (bool enable) override;
};

/* For "target native".  */

static const target_info nto_native_target_info = {
  "native",
  N_("Native process (QNX Neutrino)"),
  N_("Native process (QNX Neutrino local process, started by the \"run\" command).")
};

class nto_procfs_target_native final : public nto_procfs_target
{
  const target_info &info () const override
  { return nto_native_target_info; }
};

/* For "target procfs <node>".  */

static const target_info nto_procfs_target_info = {
  "procfs",
  N_("QNX Neutrino local or remote process"),
  N_("QNX Neutrino process.  target procfs NODE.")
};

struct nto_procfs_target_procfs final : public nto_procfs_target
{
  const target_info &info () const override
  { return nto_procfs_target_info; }
};

static ptid_t do_attach (ptid_t ptid);

/* These two globals are only ever set in procfs_open_1, but are
   referenced elsewhere.  'nto_procfs_node' is a flag used to say
   whether we are local, or we should get the current node descriptor
   for the remote QNX node.  */
static char *nodestr;
static unsigned nto_procfs_node = ND_LOCAL_NODE;

/* Return the current QNX Node, or error out.  This is a simple
   wrapper for the netmgr_strtond() function.  The reason this
   is required is because QNX node descriptors are transient so
   we have to re-acquire them every time.  */
static unsigned
nto_node (void)
{
  unsigned node;

  if (ND_NODE_CMP (nto_procfs_node, ND_LOCAL_NODE) == 0
      || nodestr == NULL)
    return ND_LOCAL_NODE;

  /* Native debugging only supports the local node.  */
  return ND_LOCAL_NODE;
}

static enum gdb_osabi
procfs_is_nto_target (bfd *abfd)
{
  return GDB_OSABI_QNXNTO;
}

/* This is called when we call 'target native' or 'target procfs
   <arg>' from the (gdb) prompt.  For QNX6 (nto), the only valid arg
   will be a QNX node string, eg: "/net/some_node".  If arg is not a
   valid QNX node, we will default to local.  */
void
nto_procfs_target::open (const char *arg, int from_tty)
{
  char *endstr;
  char buffer[50];
  int total_size;
  procfs_sysinfo *sysinfo;
  char nto_procfs_path[PATH_MAX];

  /* Offer to kill previous inferiors before opening this target.  */
  target_preopen (from_tty);

  nto_is_nto_target = procfs_is_nto_target;

  /* Set the default node used for spawning to this one,
     and only override it if there is a valid arg.  */

  xfree (nodestr);
  nodestr = NULL;

  nto_procfs_node = ND_LOCAL_NODE;
  nodestr = (arg != NULL) ? xstrdup (arg) : NULL;

  /* Native debugging only supports the local node; ignore any node
     argument (remote /net access is not built into this port).  */
  (void) endstr;
  snprintf (nto_procfs_path, PATH_MAX - 1, "%s%s",
	    (nodestr != NULL) ? nodestr : "", "/proc");

  scoped_fd fd (::open (nto_procfs_path, O_RDONLY));
  if (fd.get () == -1)
    {
      gdb_printf ("Error opening %s : %d (%s)\n", nto_procfs_path, errno,
		  safe_strerror (errno));
      error (_("Invalid procfs arg"));
    }

  sysinfo = (procfs_sysinfo *) buffer;
  if (devctl (fd.get (), DCMD_PROC_SYSINFO, sysinfo, sizeof buffer, 0) != EOK)
    {
      gdb_printf ("Error getting size: %d (%s)\n", errno,
		  safe_strerror (errno));
      error (_("Devctl failed."));
    }
  else
    {
      total_size = sysinfo->total_size;
      sysinfo = (procfs_sysinfo *) alloca (total_size);
      if (sysinfo == NULL)
	{
	  gdb_printf ("Memory error: %d (%s)\n", errno,
		      safe_strerror (errno));
	  error (_("alloca failed."));
	}
      else
	{
	  if (devctl (fd.get (), DCMD_PROC_SYSINFO, sysinfo, total_size, 0)
	      != EOK)
	    {
	      gdb_printf ("Error getting sysinfo: %d (%s)\n", errno,
			  safe_strerror (errno));
	      error (_("Devctl failed."));
	    }
	  else
	    {
	      if (sysinfo->type !=
		  nto_map_arch_to_cputype (gdbarch_bfd_arch_info
					   (current_inferior ()->arch ())->arch_name))
		error (_("Invalid target CPU."));
	    }
	}
    }

  gdb_printf ("Debugging using %s\n", nto_procfs_path);
}

static void
procfs_set_thread (ptid_t ptid)
{
  pid_t tid;

  tid = ptid.tid ();
  devctl (ctl_fd, DCMD_PROC_CURTHREAD, &tid, sizeof (tid), 0);
}

/*  Return true if the thread TH is still alive.  */

bool
nto_procfs_target::thread_alive (ptid_t ptid)
{
  pid_t tid;
  pid_t pid;
  procfs_status status;
  int err;

  tid = ptid.tid ();
  pid = ptid.pid ();

  if (::kill (pid, 0) == -1)
    return false;

  status.tid = tid;
  if ((err = devctl (ctl_fd, DCMD_PROC_TIDSTATUS,
		     &status, sizeof (status), 0)) != EOK)
    return false;

  /* Thread is alive or dead but not yet joined,
     or dead and there is an alive (or dead unjoined) thread with
     higher tid.

     If the tid is not the same as requested, requested tid is dead.  */
  return (status.tid == tid) && (status.state != STATE_DEAD);
}

static void
update_thread_private_data_name (struct thread_info *new_thread,
				 const char *newname)
{
  nto_thread_info *pti = get_nto_thread_info (new_thread);

  gdb_assert (newname != NULL);
  gdb_assert (new_thread != NULL);

  if (!pti)
    {
      pti = new nto_thread_info;
      new_thread->priv.reset (pti);
    }

  if (newname[0] == '\0')
    {
      /* QNX threads are unnamed unless the program explicitly sets a
	 name.  Synthesize a default name from the executable like other
	 native targets do, so the thread name interface always has a
	 usable value.  */
      const char *exec_file = current_program_space->exec_filename ();
      if (exec_file != nullptr)
	{
	  const char *base = strrchr (exec_file, '/');
	  newname = base != nullptr ? base + 1 : exec_file;
	}
      else
	newname = "thread";
    }

  pti->name = newname;
}

static void 
update_thread_private_data (struct thread_info *new_thread, 
			    pthread_t tid, int state, int flags)
{
  procfs_info pidinfo;
  struct _thread_name *tn;
  procfs_threadctl tctl;

#if _NTO_VERSION > 630
  gdb_assert (new_thread != NULL);

  if (devctl (ctl_fd, DCMD_PROC_INFO, &pidinfo,
	      sizeof(pidinfo), 0) != EOK)
    return;

  memset (&tctl, 0, sizeof (tctl));
  tctl.cmd = _NTO_TCTL_NAME;
  tn = (struct _thread_name *) (&tctl.data);

  /* Fetch name for the given thread.  */
  tctl.tid = tid;
  tn->name_buf_len = sizeof (tctl.data) - sizeof (*tn);
  tn->new_name_len = -1; /* Getting, not setting.  */
  if (devctl (ctl_fd, DCMD_PROC_THREADCTL, &tctl, sizeof (tctl), NULL) != EOK)
    tn->name_buf[0] = '\0';

  tn->name_buf[_NTO_THREAD_NAME_MAX] = '\0';

  update_thread_private_data_name (new_thread, tn->name_buf);

  nto_thread_info *pti = get_nto_thread_info (new_thread);
  pti->tid = tid;
  pti->state = state;
  pti->flags = flags;
#endif /* _NTO_VERSION */
}

void
nto_procfs_target::update_thread_list ()
{
  procfs_status status;
  pid_t pid;
  ptid_t ptid;
  pthread_t tid;
  struct thread_info *new_thread;

  if (ctl_fd == -1)
    return;

  prune_threads (this);

  pid = current_inferior ()->pid;

  status.tid = 1;

  for (tid = 1;; ++tid)
    {
      if (status.tid == tid 
	  && (devctl (ctl_fd, DCMD_PROC_TIDSTATUS, &status, sizeof (status), 0)
	      != EOK))
	break;
      if (status.tid != tid)
	/* The reason why this would not be equal is that devctl might have 
	   returned different tid, meaning the requested tid no longer exists
	   (e.g. thread exited).  */
	continue;
      ptid = ptid_t (pid, 0, tid);
      new_thread = current_inferior ()->find_thread (ptid);
      if (!new_thread)
	{
	  /* Do not report the initial main thread as a new-thread
	     event; native targets add the initial thread silently.  */
	  if (tid == 1)
	    new_thread = add_thread_silent (this, ptid);
	  else
	    new_thread = add_thread (this, ptid);
	}
      update_thread_private_data (new_thread, tid, status.state, 0);
      status.tid++;
    }
  return;
}

static const char * const nto_proc_state_names[] =
{
  "DEAD", "RUNNING", "READY", "STOPPED", "SEND", "RECEIVE", "REPLY",
  "STACK", "WAITTHREAD", "WAITPAGE", "SIGSUSPEND", "SIGWAITINFO",
  "NANOSLEEP", "MUTEX", "CONDVAR", "JOIN", "INTR", "SEM", "WAITCTX",
  "NET_SEND", "NET_REPLY"
};

static const char *
nto_proc_state_name (unsigned state)
{
  if (state < ARRAY_SIZE (nto_proc_state_names))
    return nto_proc_state_names[state];
  return "UNKNOWN";
}

/* Read a whole text file from /proc/<pid>/<name>.  */

static std::string
nto_read_proc_file (pid_t pid, const char *name)
{
  char path[PATH_MAX];
  std::string result;
  char buf[4096];

  snprintf (path, sizeof (path), "/proc/%d/%s", (int) pid, name);
  scoped_fd fd (::open (path, O_RDONLY));
  if (fd.get () < 0)
    return result;

  ssize_t n;
  while ((n = ::read (fd.get (), buf, sizeof (buf))) > 0)
    {
      result.append (buf, n);
      if (result.size () > 4 * 1024 * 1024)
	break;
    }
  return result;
}

static bool
nto_read_proc_memory (int fd, CORE_ADDR addr, void *buf, size_t len)
{
  if (addr > (CORE_ADDR) std::numeric_limits<off_t>::max ())
    return false;

  off_t off = (off_t) addr;
  if (::lseek (fd, off, SEEK_SET) != off)
    return false;

  char *p = (char *) buf;
  size_t got = 0;
  while (got < len)
    {
      ssize_t n = ::read (fd, p + got, len - got);
      if (n <= 0)
	return false;
      got += n;
    }
  return true;
}

static std::string
nto_read_proc_string (int fd, CORE_ADDR addr, size_t maxlen = 4096)
{
  std::string result;
  char buf[256];

  while (result.size () < maxlen)
    {
      size_t want = std::min (sizeof (buf), maxlen - result.size ());
      if (!nto_read_proc_memory (fd, addr + result.size (), buf, want))
	{
	  /* The requested chunk may cross into an unmapped page (for
	     example strings near the top of the initial stack).  Fall
	     back to single-byte reads until the terminator or a real
	     unreadable address is reached.  */
	  want = 1;
	  if (!nto_read_proc_memory (fd, addr + result.size (), buf, want))
	    break;
	}
      const char *nul = (const char *) memchr (buf, '\0', want);
      if (nul != NULL)
	{
	  result.append (buf, nul - buf);
	  break;
	}
      result.append (buf, want);
    }
  return result;
}

static std::vector<std::string>
nto_read_proc_cmdline (pid_t pid)
{
  std::vector<std::string> args;
  std::string raw = nto_read_proc_file (pid, "cmdline");
  size_t pos = 0;

  while (pos < raw.size ())
    {
      size_t end = raw.find ('\0', pos);
      if (end == std::string::npos)
	end = raw.size ();
      if (end > pos)
	args.emplace_back (raw.substr (pos, end - pos));
      pos = end + 1;
    }
  return args;
}

static std::string
nto_join_args (const std::vector<std::string> &args)
{
  std::string result;
  for (const std::string &arg : args)
    {
      if (!result.empty ())
	result.push_back (' ');
      result += arg;
    }
  return result;
}

static std::string
nto_read_proc_exe (pid_t pid)
{
  std::string exe = nto_read_proc_file (pid, "exefile");
  while (!exe.empty ()
	 && (exe.back () == '\0' || exe.back () == '\n'
	     || exe.back () == '\r'))
    exe.pop_back ();
  return exe;
}

static int
nto_open_proc_as (pid_t pid, bool *temporary)
{
  if (pid == current_inferior ()->pid && ctl_fd >= 0)
    {
      *temporary = false;
      return ctl_fd;
    }

  char path[PATH_MAX];
  snprintf (path, sizeof (path), "/proc/%d/as", (int) pid);
  *temporary = true;
  return ::open (path, O_RDONLY);
}

static void
nto_get_proc_info_fd (int fd, procfs_info *info)
{
  if (devctl (fd, DCMD_PROC_INFO, info, sizeof (*info), 0) != EOK)
    memset (info, 0, sizeof (*info));
}

static std::vector<std::string>
nto_read_proc_environ (int fd, const procfs_info *info)
{
  std::vector<std::string> env;
  struct gdbarch *gdbarch = current_inferior ()->arch ();
  enum bfd_endian byte_order = gdbarch_byte_order (gdbarch);
  int ptr_size = gdbarch_ptr_bit (gdbarch) / 8;
  gdb_byte buf[8];

  if (ptr_size != 4 && ptr_size != 8)
    return env;
  if (info->initial_stack == 0)
    return env;

  gdb_byte argc_buf[4];
  if (!nto_read_proc_memory (fd, info->initial_stack, argc_buf, 4))
    return env;
  ULONGEST argc = extract_unsigned_integer (argc_buf, 4, byte_order);

  CORE_ADDR env_addr = info->initial_stack + (argc + 2) * ptr_size;
  for (int i = 0; i < 4096; i++)
    {
      if (!nto_read_proc_memory (fd, env_addr, buf, ptr_size))
	break;
      CORE_ADDR str_addr
	= extract_unsigned_integer (buf, ptr_size, byte_order);
      if (str_addr == 0)
	break;
      env.push_back (nto_read_proc_string (fd, str_addr));
      env_addr += ptr_size;
    }
  return env;
}

static void
nto_print_proc_status_block (int fd, const procfs_info *pinfo, pid_t pid,
			     int tid)
{
  procfs_status status;
  memset (&status, 0, sizeof (status));

  if (tid == 0)
    {
      if (inferior_ptid.pid () == pid && inferior_ptid.tid () != 0)
	tid = inferior_ptid.tid ();
      else
	tid = 1;
    }

  status.tid = tid;
  if (devctl (fd, DCMD_PROC_TIDSTATUS, &status, sizeof (status), 0) != EOK)
    {
      if (devctl (fd, DCMD_PROC_STATUS, &status, sizeof (status), 0) != EOK)
	{
	  gdb_printf (_("Thread %d: status unavailable\n"), tid);
	  return;
	}
    }

  gdb_printf (_("Thread %d:\n"), (int) status.tid);
  gdb_printf (_("  state = %s (%u)\n"),
	      nto_proc_state_name (status.state), status.state);
  gdb_printf (_("  flags = 0x%x, why = 0x%x, what = 0x%x\n"),
	      status.flags, status.why, status.what);
  gdb_printf (_("  ip = %s, sp = %s\n"),
	      phex (status.ip, 0), phex (status.sp, 0));
  gdb_printf (_("  priority = %u, real priority = %u, policy = %u\n"),
	      status.priority, status.real_priority, status.policy);
  gdb_printf (_("  last cpu = %u, syscall = %d\n"),
	      status.last_cpu, (int) status.syscall);
}

/* Parse /proc/<pid>/mappings and print a coalesced mapping table.  */

static void
nto_print_proc_mappings (pid_t pid)
{
  std::string raw = nto_read_proc_file (pid, "mappings");

  if (raw.empty ())
    {
      gdb_printf (_("No mappings found for process %d\n"), (int) pid);
      return;
    }

  gdb_printf (_("Mapped address spaces:\n\n"));
  gdb_printf ("  %18s %18s %10s %10s  %-5s %s\n",
	      _("Start Addr"), _("End Addr"), _("Size"), _("Offset"),
	      _("Perms"), _("objfile"));

  bool have_prev = false;
  unsigned long long prev_start = 0, prev_end = 0, prev_size = 0;
  unsigned long long prev_offset = 0, prev_dev = 0, prev_ino = 0;
  unsigned long prev_flags = 0;
  int prev_prot = 0;
  std::string prev_name;

  auto flush_row = [&] ()
  {
    if (!have_prev)
      return;

    std::string perms;
    /* /proc/<pid>/mappings reports protection as 1/2/4 bits.  */
    perms += (prev_prot & 1) ? 'r' : '-';
    perms += (prev_prot & 2) ? 'w' : '-';
    perms += (prev_prot & 4) ? 'x' : '-';

    gdb_printf ("  %#18llx %#18llx %#10llx %#10llx  %-5s %s\n",
		prev_start, prev_end, prev_size, prev_offset,
		perms.c_str (), prev_name.c_str ());
  };

  size_t pos = 0;
  bool first_line = true;
  while (pos < raw.size ())
    {
      size_t eol = raw.find ('\n', pos);
      if (eol == std::string::npos)
	eol = raw.size ();
      std::string line = raw.substr (pos, eol - pos);
      pos = eol + 1;
      if (!line.empty () && line.back () == '\r')
	line.pop_back ();
      if (line.empty ())
	continue;
      if (first_line)
	{
	  first_line = false;
	  if (line.find ("mi_vaddr") != std::string::npos)
	    continue;
	}

      /* Split into the 15 comma-separated fields.  */
      std::vector<std::string> fields;
      size_t start = 0;
      for (int i = 0; i < 14; i++)
	{
	  size_t comma = line.find (',', start);
	  if (comma == std::string::npos)
	    break;
	  fields.push_back (line.substr (start, comma - start));
	  start = comma + 1;
	}
      fields.push_back (line.substr (start));
      if (fields.size () < 15)
	continue;

      unsigned long long vaddr = strtoull (fields[0].c_str (), NULL, 0);
      unsigned long long offset = strtoull (fields[13].c_str (), NULL, 0);
      unsigned long flags = strtoul (fields[1].c_str (), NULL, 0);
      int prot = (int) strtoul (fields[4].c_str (), NULL, 0);
      unsigned long long dev = strtoull (fields[11].c_str (), NULL, 0);
      unsigned long long ino = strtoull (fields[12].c_str (), NULL, 0);
      const std::string &name = fields[14];

      unsigned long long size = strtoull (fields[9].c_str (), NULL, 0);
      if (size == 0)
	size = 0x1000;
      /* Adjacent rows only coalesce if they are truly contiguous.  */
      bool contiguous = have_prev
	&& vaddr == prev_end
	&& offset == prev_offset + prev_size
	&& flags == prev_flags
	&& prot == prev_prot
	&& dev == prev_dev && ino == prev_ino
	&& name == prev_name;

      if (contiguous)
	{
	  prev_end += size;
	  prev_size += size;
	}
      else
	{
	  flush_row ();
	  prev_start = vaddr;
	  prev_end = vaddr + size;
	  prev_size = size;
	  prev_offset = offset;
	  prev_flags = flags;
	  prev_prot = prot;
	  prev_dev = dev;
	  prev_ino = ino;
	  prev_name = name;
	  have_prev = true;
	}
    }
  flush_row ();
  gdb_printf ("\n");
}

static std::string
nto_osdata_user_name (uid_t uid)
{
  struct passwd pwd;
  struct passwd *res = NULL;
  char buf[1024];

  if (getpwuid_r (uid, &pwd, buf, sizeof (buf), &res) == 0
      && res != NULL && res->pw_name != NULL)
    return res->pw_name;
  return string_printf ("%u", (unsigned) uid);
}

static std::string
nto_osdata_process_command (pid_t pid)
{
  std::vector<std::string> args = nto_read_proc_cmdline (pid);
  std::string command = nto_join_args (args);
  if (command.empty ())
    command = nto_read_proc_exe (pid);
  if (command.empty ())
    command = "?";
  return command;
}

static std::string
nto_osdata_processes_xml (void)
{
  std::string buffer = "<osdata type=\"processes\">\n";
  gdb_dir_up dp (opendir ("/proc"));
  if (dp != NULL)
    {
      struct dirent *dirp;
      while ((dirp = readdir (dp.get ())) != NULL)
	{
	  if (!isdigit ((unsigned char) dirp->d_name[0]))
	    continue;
	  pid_t pid = (pid_t) atoi (dirp->d_name);
	  if (pid <= 0)
	    continue;

	  char path[PATH_MAX];
	  snprintf (path, sizeof (path), "/proc/%d/as", (int) pid);
	  scoped_fd fd (::open (path, O_RDONLY));
	  if (fd.get () < 0)
	    continue;

	  procfs_info info;
	  if (devctl (fd.get (), DCMD_PROC_INFO, &info, sizeof (info), 0)
	      != EOK)
	    continue;

	  std::string user = nto_osdata_user_name (info.uid);
	  std::string command = nto_osdata_process_command (pid);

	  std::vector<unsigned> cores;
	  unsigned nthreads = info.num_threads;
	  if (nthreads > 4096)
	    nthreads = 4096;
	  for (unsigned tid = 1; tid <= nthreads; tid++)
	    {
	      procfs_status status;
	      memset (&status, 0, sizeof (status));
	      status.tid = tid;
	      if (devctl (fd.get (), DCMD_PROC_TIDSTATUS, &status,
			  sizeof (status), 0) != EOK)
		continue;
	      if (status.last_cpu != 0xffff
		  && std::find (cores.begin (), cores.end (), status.last_cpu)
		       == cores.end ())
		cores.push_back (status.last_cpu);
	    }
	  std::sort (cores.begin (), cores.end ());
	  std::string cores_str;
	  for (size_t i = 0; i < cores.size (); i++)
	    {
	      if (i > 0)
		cores_str.push_back (',');
	      string_appendf (cores_str, "%u", cores[i]);
	    }

	  string_xml_appendf
	    (buffer,
	     "<item>"
	     "<column name=\"pid\">%d</column>"
	     "<column name=\"user\">%s</column>"
	     "<column name=\"command\">%s</column>"
	     "<column name=\"cores\">%s</column>"
	     "</item>\n",
	     (int) pid, user.c_str (), command.c_str (),
	     cores_str.c_str ());
	}
    }
  buffer += "</osdata>\n";
  return buffer;
}

static std::string
nto_osdata_threads_xml (void)
{
  std::string buffer = "<osdata type=\"threads\">\n";
  gdb_dir_up dp (opendir ("/proc"));

  if (dp != NULL)
    {
      struct dirent *dirp;
      while ((dirp = readdir (dp.get ())) != NULL)
	{
	  if (!isdigit ((unsigned char) dirp->d_name[0]))
	    continue;
	  pid_t pid = (pid_t) atoi (dirp->d_name);
	  if (pid <= 0)
	    continue;

	  char path[PATH_MAX];
	  snprintf (path, sizeof (path), "/proc/%d/as", (int) pid);
	  scoped_fd fd (::open (path, O_RDONLY));
	  if (fd.get () < 0)
	    continue;

	  procfs_info info;
	  if (devctl (fd.get (), DCMD_PROC_INFO, &info, sizeof (info), 0)
	      != EOK)
	    continue;

	  std::string command = nto_osdata_process_command (pid);
	  unsigned nthreads = info.num_threads;
	  if (nthreads > 4096)
	    nthreads = 4096;
	  for (unsigned tid = 1; tid <= nthreads; tid++)
	    {
	      procfs_status status;
	      memset (&status, 0, sizeof (status));
	      status.tid = tid;
	      if (devctl (fd.get (), DCMD_PROC_TIDSTATUS, &status,
			  sizeof (status), 0) != EOK)
		continue;
	      string_xml_appendf
		(buffer,
		 "<item>"
		 "<column name=\"pid\">%d</column>"
		 "<column name=\"command\">%s</column>"
		 "<column name=\"tid\">%d</column>"
		 "<column name=\"core\">%u</column>"
		 "</item>\n",
		 (int) pid, command.c_str (), (int) tid,
		 (unsigned) status.last_cpu);
	    }
	}
    }

  buffer += "</osdata>\n";
  return buffer;
}

static std::string
nto_osdata_types_xml (void)
{
  std::string buffer = "<osdata type=\"types\">\n";
  string_xml_appendf
    (buffer,
     "<item>"
     "<column name=\"Type\">%s</column>"
     "<column name=\"Description\">%s</column>"
     "<column name=\"Title\">%s</column>"
     "</item>\n",
     "processes", "Processes", "Listing of all processes");
  string_xml_appendf
    (buffer,
     "<item>"
     "<column name=\"Type\">%s</column>"
     "<column name=\"Description\">%s</column>"
     "<column name=\"Title\">%s</column>"
     "</item>\n",
     "threads", "Threads", "Listing of all threads");
  buffer += "</osdata>\n";
  return buffer;
}

static void
procfs_pidlist (const char *args, int from_tty)
{
  struct dirent *dirp = NULL;
  char buf[PATH_MAX];
  procfs_info *pidinfo = NULL;
  procfs_debuginfo *info = NULL;
  procfs_status *status = NULL;
  pid_t num_threads = 0;
  pid_t pid;
  char name[512];
  char procfs_dir[PATH_MAX];

  snprintf (procfs_dir, sizeof (procfs_dir), "%s%s",
	    (nodestr != NULL) ? nodestr : "", "/proc");

  gdb_dir_up dp (opendir (procfs_dir));
  if (dp == NULL)
    {
      gdb_printf (gdb_stderr, "failed to opendir \"%s\" - %d (%s)",
		  procfs_dir, errno, safe_strerror (errno));
      return;
    }

  /* Start scan at first pid.  */
  rewinddir (dp.get ());

  do
    {
      /* Get the right pid and procfs path for the pid.  */
      do
	{
	  dirp = readdir (dp.get ());
	  if (dirp == NULL)
	    return;
	  snprintf (buf, sizeof (buf), "%s%s/%s/as",
		    (nodestr != NULL) ? nodestr : "",
		    "/proc", dirp->d_name);
	  pid = atoi (dirp->d_name);
	}
      while (pid == 0);

      /* Open the procfs path.  */
      scoped_fd fd (::open (buf, O_RDONLY));
      if (fd.get () == -1)
	{
	  /* Processes can disappear while we scan /proc; don't spam the
	     output for that normal race.  */
	  if (errno != ESRCH && errno != ENOENT)
	    gdb_printf (gdb_stderr, "failed to open %s - %d (%s)\n",
			buf, errno, safe_strerror (errno));
	  continue;
	}

      pidinfo = (procfs_info *) buf;
      if (devctl (fd.get (), DCMD_PROC_INFO, pidinfo, sizeof (buf), 0) != EOK)
	{
	  gdb_printf (gdb_stderr,
		      "devctl DCMD_PROC_INFO failed - %d (%s)\n",
		      errno, safe_strerror (errno));
	  break;
	}
      num_threads = pidinfo->num_threads;

      info = (procfs_debuginfo *) buf;
      if (devctl (fd.get (), DCMD_PROC_MAPDEBUG_BASE, info, sizeof (buf), 0)
	  != EOK)
	strcpy (name, "unavailable");
      else
	strcpy (name, info->path);

      /* Collect state info on all the threads.  */
      status = (procfs_status *) buf;
      for (status->tid = 1; status->tid <= num_threads; status->tid++)
	{
	  const int err
	    = devctl (fd.get (), DCMD_PROC_TIDSTATUS, status, sizeof (buf), 0);
	  gdb_printf ("%s - %d", name, pid);
	  if (err == EOK && status->tid != 0)
	    gdb_printf ("/%d\n", status->tid);
	  else
	    {
	      gdb_printf ("\n");
	      break;
	    }
	}
    }
  while (dirp != NULL);
}

bool
nto_procfs_target::info_proc (const char *args, enum info_proc_what what)
{
  pid_t pid = current_inferior ()->pid;
  int tid = 0;
  const char *p = args != NULL ? args : "";

  while (*p == ' ' || *p == '\t')
    p++;
  if (*p != '\0')
    {
      char *end = NULL;
      if (isdigit ((unsigned char) *p))
	{
	  pid = (pid_t) strtol (p, &end, 10);
	  p = end;
	  if (*p == '/')
	    tid = (int) strtol (p + 1, &end, 10);
	}
      else if (*p == '/')
	tid = (int) strtol (p + 1, &end, 10);
    }

  if (pid <= 0)
    error (_("No current process: you must name one."));

  bool temporary = false;
  int fd = nto_open_proc_as (pid, &temporary);
  if (fd < 0)
    error (_("Could not open /proc/%d/as: %d (%s)"),
	   (int) pid, errno, safe_strerror (errno));
  scoped_fd temp_fd (temporary ? fd : -1);

  procfs_info info;
  nto_get_proc_info_fd (fd, &info);

  bool do_minimal = (what == IP_MINIMAL || what == IP_ALL);
  bool do_mappings = (what == IP_MAPPINGS || what == IP_ALL);
  bool do_status = (what == IP_STATUS || what == IP_ALL);
  bool do_stat = (what == IP_STAT || what == IP_ALL);
  bool do_cmdline = (what == IP_CMDLINE || what == IP_ALL);
  bool do_environ = (what == IP_ENVIRON || what == IP_ALL);
  bool do_exe = (what == IP_EXE || what == IP_ALL);
  bool do_cwd = (what == IP_CWD || what == IP_ALL);
  bool do_files = (what == IP_FILES || what == IP_ALL);

  if (what == IP_MINIMAL)
    {
      gdb_printf (_("process %d\n"), (int) pid);
      std::string cmd = nto_join_args (nto_read_proc_cmdline (pid));
      std::string exe = nto_read_proc_exe (pid);
      if (!cmd.empty ())
	gdb_printf (_("cmd = %s\n"), cmd.c_str ());
      if (!exe.empty ())
	gdb_printf (_("exe = %s\n"), exe.c_str ());
      if (info.num_threads != 0)
	gdb_printf (_("Process has %u thread%s.\n"),
		    info.num_threads, info.num_threads == 1 ? "" : "s");
    }
  else if (what == IP_ALL)
    {
      gdb_printf (_("process %d\n"), (int) pid);
      if (info.num_threads != 0)
	gdb_printf (_("Process has %u thread%s.\n"),
		    info.num_threads, info.num_threads == 1 ? "" : "s");
    }

  if (do_cmdline)
    {
      std::string cmd = nto_join_args (nto_read_proc_cmdline (pid));
      gdb_printf (_("cmdline = %s\n"), cmd.c_str ());
    }

  if (do_exe)
    {
      std::string exe = nto_read_proc_exe (pid);
      gdb_printf (_("exe = %s\n"), exe.c_str ());
    }

  if (do_cwd)
    gdb_printf (_("cwd = <not available via QNX procfs>\n"));

  if (do_environ)
    {
      std::vector<std::string> env = nto_read_proc_environ (fd, &info);
      if (env.empty ())
	gdb_printf (_("No environment information available.\n"));
      else
	{
	  gdb_printf (_("Environment:\n"));
	  for (const std::string &entry : env)
	    gdb_printf ("  %s\n", entry.c_str ());
	}
    }

  if (do_stat)
    {
      gdb_printf (_("process %d:\n"), (int) pid);
      gdb_printf (_("  parent = %d, pgrp = %d, session = %d\n"),
		  (int) info.parent, (int) info.pgrp, (int) info.sid);
      gdb_printf (_("  uid = %u, gid = %u, euid = %u, egid = %u, "
		    "suid = %u, sgid = %u\n"),
		  (unsigned) info.uid, (unsigned) info.gid,
		  (unsigned) info.euid, (unsigned) info.egid,
		  (unsigned) info.suid, (unsigned) info.sgid);
      gdb_printf (_("  umask = 0%o, priority = %u, threads = %u, "
		    "timers = %u\n"),
		  info.umask, info.priority, info.num_threads,
		  info.num_timers);
      gdb_printf (_("  base address = %s, initial stack = %s\n"),
		  phex (info.base_address, 0), phex (info.initial_stack, 0));
      gdb_printf (_("  start = %llu ns, user = %llu ns, system = %llu ns\n"),
		  (unsigned long long) info.start_time,
		  (unsigned long long) info.utime,
		  (unsigned long long) info.stime);
    }

  if (do_status)
    {
      if (what == IP_STATUS)
	{
	  gdb_printf (_("process %d:\n"), (int) pid);
	  gdb_printf (_("  threads = %u, timers = %u, priority = %u\n"),
		      info.num_threads, info.num_timers, info.priority);
	}
      nto_print_proc_status_block (fd, &info, pid, tid);
    }

  if (do_mappings)
    nto_print_proc_mappings (pid);

  if (do_files)
    gdb_printf (_("Open file descriptor information is not available "
		  "via QNX procfs.\n"));

  return true;
}

std::vector<static_tracepoint_marker>
nto_procfs_target::static_tracepoint_markers_by_strid (const char *id)
{
  /* QNX Neutrino does not provide SystemTap/UST static tracepoint
     markers, but returning an empty list lets the generic
     "info static-tracepoint-markers" command work without complaining
     that the target does not support the operation at all.  */
  return {};
}

static void
procfs_meminfo (const char *args, int from_tty)
{
  procfs_mapinfo *mapinfos = NULL;
  static int num_mapinfos = 0;
  procfs_mapinfo *mapinfo_p, *mapinfo_p2;
  int flags = ~0, err, num, i, j;

  struct
  {
    procfs_debuginfo info;
    char buff[_POSIX_PATH_MAX];
  } map;

  struct info
  {
    CORE_ADDR addr;
    CORE_ADDR size;
    unsigned flags;
    CORE_ADDR debug_vaddr;
    unsigned long long offset;
  };

  struct printinfo
  {
    unsigned long long ino;
    unsigned long long dev;
    struct info text;
    struct info data;
    char name[256];
  } printme;

  /* Get the number of map entrys.  */
  err = devctl (ctl_fd, DCMD_PROC_MAPINFO, NULL, 0, &num);
  if (err != EOK)
    {
      printf ("failed devctl num mapinfos - %d (%s)\n", err,
	      safe_strerror (err));
      return;
    }

  mapinfos = XNEWVEC (procfs_mapinfo, num);

  num_mapinfos = num;
  mapinfo_p = mapinfos;

  /* Fill the map entrys.  */
  err = devctl (ctl_fd, DCMD_PROC_MAPINFO, mapinfo_p, num
		* sizeof (procfs_mapinfo), &num);
  if (err != EOK)
    {
      printf ("failed devctl mapinfos - %d (%s)\n", err, safe_strerror (err));
      xfree (mapinfos);
      return;
    }

  num = std::min (num, num_mapinfos);

  /* Run through the list of mapinfos, and store the data and text info
     so we can print it at the bottom of the loop.  */
  for (mapinfo_p = mapinfos, i = 0; i < num; i++, mapinfo_p++)
    {
      if (!(mapinfo_p->flags & flags))
	mapinfo_p->ino = 0;

      if (mapinfo_p->ino == 0)	/* Already visited.  */
	continue;

      map.info.vaddr = mapinfo_p->vaddr;

      err = devctl (ctl_fd, DCMD_PROC_MAPDEBUG, &map, sizeof (map), 0);
      if (err != EOK)
	continue;

      memset (&printme, 0, sizeof printme);
      printme.dev = mapinfo_p->dev;
      printme.ino = mapinfo_p->ino;
      printme.text.addr = mapinfo_p->vaddr;
      printme.text.size = mapinfo_p->size;
      printme.text.flags = mapinfo_p->flags;
      printme.text.offset = mapinfo_p->offset;
      printme.text.debug_vaddr = map.info.vaddr;
      strcpy (printme.name, map.info.path);

      /* Check for matching data.  */
      for (mapinfo_p2 = mapinfos, j = 0; j < num; j++, mapinfo_p2++)
	{
	  if (mapinfo_p2->vaddr != mapinfo_p->vaddr
	      && mapinfo_p2->ino == mapinfo_p->ino
	      && mapinfo_p2->dev == mapinfo_p->dev)
	    {
	      map.info.vaddr = mapinfo_p2->vaddr;
	      err =
		devctl (ctl_fd, DCMD_PROC_MAPDEBUG, &map, sizeof (map), 0);
	      if (err != EOK)
		continue;

	      if (strcmp (map.info.path, printme.name))
		continue;

	      /* Lower debug_vaddr is always text, if necessary, swap.  */
	      if (map.info.vaddr < printme.text.debug_vaddr)
		{
		  memcpy (&(printme.data), &(printme.text),
			  sizeof (printme.data));
		  printme.text.addr = mapinfo_p2->vaddr;
		  printme.text.size = mapinfo_p2->size;
		  printme.text.flags = mapinfo_p2->flags;
		  printme.text.offset = mapinfo_p2->offset;
		  printme.text.debug_vaddr = map.info.vaddr;
		}
	      else
		{
		  printme.data.addr = mapinfo_p2->vaddr;
		  printme.data.size = mapinfo_p2->size;
		  printme.data.flags = mapinfo_p2->flags;
		  printme.data.offset = mapinfo_p2->offset;
		  printme.data.debug_vaddr = map.info.vaddr;
		}
	      mapinfo_p2->ino = 0;
	    }
	}
      mapinfo_p->ino = 0;

      gdb_printf ("%s\n", printme.name);
      gdb_printf ("\ttext=%#llx bytes @ %s\n",
		  (unsigned long long) printme.text.size,
		  phex (printme.text.addr, 0));
      gdb_printf ("\t\tflags=%#x\n", printme.text.flags);
      gdb_printf ("\t\tdebug=%s\n", phex (printme.text.debug_vaddr, 0));
      gdb_printf ("\t\toffset=%#llx\n", printme.text.offset);
      if (printme.data.size)
	{
	  gdb_printf ("\tdata=%#llx bytes @ %s\n",
		      (unsigned long long) printme.data.size,
		      phex (printme.data.addr, 0));
	  gdb_printf ("\t\tflags=%#x\n", printme.data.flags);
	  gdb_printf ("\t\tdebug=%s\n",
		      phex (printme.data.debug_vaddr, 0));
	  gdb_printf ("\t\toffset=%#llx\n", printme.data.offset);
	}
      gdb_printf ("\tdev=%#llx\n", printme.dev);
      gdb_printf ("\tino=%#llx\n", printme.ino);
    }
  xfree (mapinfos);
  return;
}

/* Print status information about what we're accessing.  */
void
nto_procfs_target::files_info ()
{
  struct inferior *inf = current_inferior ();

  gdb_printf ("\tUsing the running image of %s %s via %s.\n",
	      inf->attach_flag ? "attached" : "child",
	      target_pid_to_str (ptid_t (inf->pid)).c_str (),
	      (nodestr != NULL) ? nodestr : "local node");
}

/* Target to_pid_to_exec_file implementation.  */

const char *
nto_procfs_target::pid_to_exec_file (const int pid)
{
  int proc_fd;
  static char proc_path[PATH_MAX];
  ssize_t rd;

  /* Read exe file name.  */
  snprintf (proc_path, sizeof (proc_path), "%s/proc/%d/exefile",
	    (nodestr != NULL) ? nodestr : "", pid);
  proc_fd = ::open (proc_path, O_RDONLY);
  if (proc_fd == -1)
    return NULL;

  rd = read (proc_fd, proc_path, sizeof (proc_path) - 1);
  ::close (proc_fd);
  if (rd <= 0)
    {
      proc_path[0] = '\0';
      return NULL;
    }
  proc_path[rd] = '\0';
  return proc_path;
}

/* Attach to process PID, then initialize for debugging it.  */
void
nto_procfs_target::attach (const char *args, int from_tty)
{
  int pid;
  struct inferior *inf;

  pid = parse_pid_to_attach (args);

  if (pid == getpid ())
    error (_("Attaching GDB to itself is not a good idea..."));

  target_announce_attach (from_tty, pid);

  ptid_t ptid = do_attach (ptid_t (pid));
  nto_process_exited = false;
  inf = current_inferior ();
  inferior_appeared (inf, pid);
  inf->attach_flag = true;

  if (!inf->target_is_pushed (this))
    inf->push_target (this);

  update_thread_list ();

  switch_to_thread (current_inferior ()->find_thread (ptid));
}

void
nto_procfs_target::post_attach (int pid)
{
  if (current_program_space->exec_bfd ())
    {
      scoped_restore restore_in_initial_library_scan
	= make_scoped_restore (&current_inferior ()->in_initial_library_scan,
			       true);
      solib_create_inferior_hook (0);
    }
}

static ptid_t
do_attach (ptid_t ptid)
{
  procfs_status status;
  struct sigevent event;
  char path[PATH_MAX];

  snprintf (path, PATH_MAX - 1, "%s%s/%d/as",
	    (nodestr != NULL) ? nodestr : "", "/proc", ptid.pid ());
  ctl_fd = ::open (path, O_RDWR);
  if (ctl_fd == -1)
    error (_("couldn't open /proc file %s, error %d (%s)"), path, errno,
	   safe_strerror (errno));
  if (devctl (ctl_fd, DCMD_PROC_STOP, &status, sizeof (status), 0) != EOK)
    error (_("Couldn't stop process"));

  /* Define a sigevent for process stopped notification.  */
  event.sigev_notify = SIGEV_SIGNAL_THREAD;
  event.sigev_signo = SIGUSR1;
  event.sigev_code = 0;
  event.sigev_value.sival_ptr = NULL;
  event.sigev_priority = -1;
  /* QNX 8 requires the event to be registered with the system manager
     connection before passing it to the kernel via DCMD_PROC_EVENT.  */
  if (MsgRegisterEvent (&event, SYSMGR_COID) != 0)
    warning (_("Unable to register process stop event: %d (%s)"),
	     errno, safe_strerror (errno));
  if (devctl (ctl_fd, DCMD_PROC_EVENT, &event, sizeof (event), 0) != EOK)
    warning (_("Unable to set process stop event: %d (%s)"),
	     errno, safe_strerror (errno));

  nto_interrupt_requested = false;
  nto_quiet_stop_requested = false;
  nto_stop_consumed = true;
  if (devctl (ctl_fd, DCMD_PROC_STATUS, &status, sizeof (status), 0) == EOK
      && status.flags & _DEBUG_FLAG_STOPPED)
    SignalKill (nto_node (), ptid.pid (), 0, SIGCONT, 0, 0);
  nto_init_solib_absolute_prefix ();
  return ptid_t (ptid.pid (), 0, status.tid);
}

/* Ask the user what to do when an interrupt is received.  */
static void
interrupt_query (void)
{
  if (query (_("Interrupted while waiting for the program.\n\
Give up (and stop debugging it)? ")))
    {
      target_mourn_inferior (inferior_ptid);
      quit ();
    }
}

/* The user typed ^C twice.  */
static void
nto_handle_sigint_twice (int signo)
{
  signal (signo, ofunc);
  interrupt_query ();
  signal (signo, nto_handle_sigint_twice);
}

static void
nto_handle_sigint (int signo)
{
  /* If this doesn't work, try more severe steps.  */
  signal (signo, nto_handle_sigint_twice);

  target_interrupt ();
}

void
nto_procfs_target::async (bool enable)
{
  if (enable)
    {
      if (!nto_event_pipe.is_open ()
	  && !nto_event_pipe.open_pipe ())
	internal_error (_("creating event pipe failed."));

      signal (SIGUSR1, nto_async_sigusr1_handler);
      sigset_t set;
      sigemptyset (&set);
      sigaddset (&set, SIGUSR1);
      sigprocmask (SIG_UNBLOCK, &set, NULL);

      add_file_handler (nto_event_pipe.event_fd (), nto_async_event_handler,
			nullptr, "nto-procfs", false);

      /* There may be events pending from before async mode was enabled.  */
      nto_event_pipe.mark ();
    }
  else
    {
      if (!is_async_p ())
	return;

      delete_file_handler (nto_event_pipe.event_fd ());

      sigset_t set;
      sigemptyset (&set);
      sigaddset (&set, SIGUSR1);
      sigprocmask (SIG_BLOCK, &set, NULL);
      signal (SIGUSR1, SIG_IGN);

      nto_event_pipe.close_pipe ();
    }
}

ptid_t
nto_procfs_target::wait (ptid_t ptid, struct target_waitstatus *ourstatus,
			 target_wait_flags options)
{
  sigset_t set;
  siginfo_t info;
  procfs_status status;
  static enum gdb_signal exit_signo = GDB_SIGNAL_0;	/* To track signals that cause termination.  */

  ourstatus->set_spurious ();

  if (is_async_p ())
    nto_event_pipe.flush ();

  int inf_pid = current_inferior ()->pid;
  if (inf_pid == 0)
    {
      ourstatus->set_stopped (GDB_SIGNAL_0);
      exit_signo = GDB_SIGNAL_0;
      return null_ptid;
    }

  if (nto_pending_bp_stop)
    {
      nto_pending_bp_stop = false;
      nto_last_passed_signal = GDB_SIGNAL_0;
      nto_stop_consumed = true;
      ourstatus->set_stopped (GDB_SIGNAL_TRAP);
      return nto_pending_bp_ptid;
    }

  sigemptyset (&set);
  sigaddset (&set, SIGUSR1);

  devctl (ctl_fd, DCMD_PROC_STATUS, &status, sizeof (status), 0);

  /* If the process has already exited before we read STATUS, the
     kernel may still return the previous stopped-thread status.  Reap
     with waitpid() so we notice termination reliably, especially when
     the last threads exit in rapid succession.  */
  int waitval = 0;
  pid_t wpid = waitpid (inf_pid, &waitval, WNOHANG);
  if (wpid == inf_pid)
    {
      if (exit_signo)
	ourstatus->set_signalled (exit_signo);
      else if (WIFSIGNALED (waitval))
	ourstatus->set_signalled
	  (gdb_signal_from_host (WTERMSIG (waitval)));
      else
	ourstatus->set_exited (WIFEXITED (waitval) ? WEXITSTATUS (waitval) : 0);
      exit_signo = GDB_SIGNAL_0;
      nto_stop_consumed = true;
      nto_process_exited = true;
      int tid = status.tid != 0 ? status.tid : 1;
      return ptid_t (inf_pid, 0, tid);
    }

  if ((options & TARGET_WNOHANG) != 0
      && (nto_stop_consumed || !(status.flags & _DEBUG_FLAG_ISTOP)))
    {
      ourstatus->set_ignore ();
      return minus_one_ptid;
    }

  while (!(status.flags & _DEBUG_FLAG_ISTOP))
    {
      ofunc = signal (SIGINT, nto_handle_sigint);
      if (is_async_p ())
	{
	  struct pollfd pfd = { nto_event_pipe.event_fd (), POLLIN, 0 };
	  poll (&pfd, 1, 20);
	  if (pfd.revents & POLLIN)
	    nto_event_pipe.flush ();
	}
      else
	{
	  struct timespec ts = { 0, 20000000 };
	  sigtimedwait (&set, &info, &ts);
	}
      signal (SIGINT, ofunc);
      if (devctl (ctl_fd, DCMD_PROC_STATUS, &status,
		  sizeof (status), 0) != EOK)
	break;
      if ((options & TARGET_WNOHANG) != 0
	  && (nto_stop_consumed || !(status.flags & _DEBUG_FLAG_ISTOP)))
	{
	  ourstatus->set_ignore ();
	  return minus_one_ptid;
	}
    }

  nto_inferior_data (NULL)->stopped_flags = status.flags;
  nto_inferior_data (NULL)->stopped_pc = status.ip;

  if (status.flags & _DEBUG_FLAG_SSTEP)
    {
      /* A signal may arrive while the thread is being single-stepped
	 (for example an alarm during a branch-to-self loop).  Do not
	 hide it behind the step trap.  */
      if ((status.why == _DEBUG_WHY_SIGNALLED
	   || status.why == _DEBUG_WHY_FAULTED)
	  && status.info.si_signo != SIGTRAP
	  && status.info.si_signo != 0)
	{
	  ourstatus->set_stopped
	    (gdb_signal_from_host (status.info.si_signo));
	  if (status.why == _DEBUG_WHY_FAULTED)
	    exit_signo = ourstatus->sig ();
	  else
	    exit_signo = GDB_SIGNAL_0;
	}
      else
	ourstatus->set_stopped (GDB_SIGNAL_TRAP);
    }
  /* Was it a breakpoint?  */
  else if (status.flags & _DEBUG_FLAG_TRACE)
    ourstatus->set_stopped (GDB_SIGNAL_TRAP);
  else if (status.flags & _DEBUG_FLAG_ISTOP)
    {
      switch (status.why)
	{
	case _DEBUG_WHY_SIGNALLED:
	  ourstatus->set_stopped (gdb_signal_from_host (status.info.si_signo));
	  exit_signo = GDB_SIGNAL_0;
	  break;
	case _DEBUG_WHY_FAULTED:
	  if (status.info.si_signo == SIGTRAP)
	    {
	      ourstatus->set_stopped (GDB_SIGNAL_0);
	      exit_signo = GDB_SIGNAL_0;
	    }
	  else
	    {
	      ourstatus->set_stopped
		(gdb_signal_from_host (status.info.si_signo));
	      exit_signo = ourstatus->sig ();
	    }
	  break;

	case _DEBUG_WHY_TERMINATED:
	  {
	    if (exit_signo)
	      {
		/* Abnormal death.  */
		ourstatus->set_signalled (exit_signo);
	      }
	    else if ((status.what == 0 || status.what == SIGCONT)
		     && nto_last_passed_signal != GDB_SIGNAL_0)
	      {
		/* A fatal signal leaves what == 0, indistinguishable
		   from exit(0), so use the signal that was requested on
		   this resume.  */
		ourstatus->set_signalled (nto_last_passed_signal);
	      }
	    else
	      {
		/* The QNX procfs status reports the process exit status
		   in the "what" field.  Relying on waitpid here can
		   yield 0 because the process is only reaped after the
		   debugger connection is closed.  */
		ourstatus->set_exited (status.what);
	      }
	    exit_signo = GDB_SIGNAL_0;
	    nto_last_passed_signal = GDB_SIGNAL_0;
	    break;
	  }

	case _DEBUG_WHY_REQUESTED:
	  /* A user interrupt is reported as SIGINT; an explicit target_stop
	     (such as an inferior call timeout) is quiet; other requested
	     stops use SIGSTOP for GDB's quiet-stop handling.  */
	  if (nto_quiet_stop_requested)
	    ourstatus->set_stopped (GDB_SIGNAL_0);
	  else
	    ourstatus->set_stopped (nto_interrupt_requested
				    ? GDB_SIGNAL_INT : GDB_SIGNAL_STOP);
	  nto_interrupt_requested = false;
	  nto_quiet_stop_requested = false;
	  exit_signo = GDB_SIGNAL_0;
	  break;
	}
    }

  {
    int pid = status.pid != 0 ? status.pid : inf_pid;
    int tid = status.tid;
    if (tid == 0)
      {
	auto &tl = current_inferior ()->thread_list;
	if (!tl.empty ())
	  tid = tl.front ().ptid.tid ();
      }
    if (tid == 0)
      tid = 1;
    nto_last_passed_signal = GDB_SIGNAL_0;
    if (ourstatus->kind () != TARGET_WAITKIND_IGNORE)
      nto_stop_consumed = true;
    if (ourstatus->kind () == TARGET_WAITKIND_EXITED
	|| ourstatus->kind () == TARGET_WAITKIND_SIGNALLED)
      nto_process_exited = true;
    return ptid_t (pid, 0, tid);
  }
}

/* Read the current values of the inferior's registers, both the
   general register set and floating point registers (if supported)
   and update gdb's idea of their current values.  */
void
nto_procfs_target::fetch_registers (struct regcache *regcache, int regno)
{
  union
  {
    procfs_greg greg;
    procfs_fpreg fpreg;
    procfs_altreg altreg;
  }
  reg;
  int regsize;

  procfs_set_thread (regcache->ptid ());
  if (devctl (ctl_fd, DCMD_PROC_GETGREG, &reg, sizeof (reg), &regsize) == EOK)
    nto_supply_gregset (regcache, (char *) &reg.greg);
  if (devctl (ctl_fd, DCMD_PROC_GETFPREG, &reg, sizeof (reg), &regsize)
      == EOK)
    nto_supply_fpregset (regcache, (char *) &reg.fpreg);
  if (devctl (ctl_fd, DCMD_PROC_GETALTREG, &reg, sizeof (reg), &regsize)
      == EOK)
    nto_supply_altregset (regcache, (char *) &reg.altreg);
}

/* Helper for procfs_xfer_partial that handles memory transfers.
   Arguments are like target_xfer_partial.  */

static enum target_xfer_status
procfs_xfer_memory (gdb_byte *readbuf, const gdb_byte *writebuf,
		    ULONGEST memaddr, ULONGEST len, ULONGEST *xfered_len)
{
  int nbytes;

  /* Reject addresses that cannot be represented as a non-negative file
     offset.  In particular, lseek returns -1 on failure, which must not
     be confused with the address (off_t) -1.  */
  if (memaddr > (ULONGEST) std::numeric_limits<off_t>::max ())
    return TARGET_XFER_E_IO;

  off_t off = (off_t) memaddr;
  if (lseek (ctl_fd, off, SEEK_SET) != off)
    return TARGET_XFER_E_IO;

  if (writebuf != NULL)
    nbytes = write (ctl_fd, writebuf, len);
  else
    nbytes = read (ctl_fd, readbuf, len);
  if (nbytes <= 0)
    return TARGET_XFER_E_IO;
  *xfered_len = nbytes;
  return TARGET_XFER_OK;
}

/* Target to_xfer_partial implementation.  */

enum target_xfer_status
nto_procfs_target::xfer_partial (enum target_object object,
				 const char *annex, gdb_byte *readbuf,
				 const gdb_byte *writebuf, ULONGEST offset,
				 ULONGEST len, ULONGEST *xfered_len)
{
  switch (object)
    {
    case TARGET_OBJECT_MEMORY:
      return procfs_xfer_memory (readbuf, writebuf, offset, len, xfered_len);
    case TARGET_OBJECT_OSDATA:
      if (readbuf != NULL)
	{
	  static std::string osdata_buffer;
	  static std::string osdata_type;
	  std::string type
	    = (annex != NULL && *annex != '\0') ? annex : "types";

	  if (offset == 0 || type != osdata_type)
	    {
	      osdata_type = type;
	      if (type == "types")
		osdata_buffer = nto_osdata_types_xml ();
	      else if (type == "processes")
		osdata_buffer = nto_osdata_processes_xml ();
	      else if (type == "threads")
		osdata_buffer = nto_osdata_threads_xml ();
	      else
		osdata_buffer.clear ();
	    }

	  if (offset >= osdata_buffer.size ())
	    return TARGET_XFER_EOF;
	  ULONGEST n = std::min<ULONGEST> (len,
					   osdata_buffer.size () - offset);
	  memcpy (readbuf, osdata_buffer.data () + offset, n);
	  *xfered_len = n;
	  return TARGET_XFER_OK;
	}
      /* Fallthru */
    case TARGET_OBJECT_AUXV:
      if (readbuf != NULL)
	{
	  int err;
	  CORE_ADDR initial_stack;
	  debug_process_t procinfo;
	  /* For 32-bit architecture, size of auxv_t is 8 bytes.  */
	  const unsigned int sizeof_auxv_t = sizeof (auxv_t);
	  const unsigned int sizeof_tempbuf = 20 * sizeof_auxv_t;
	  int tempread;
	  gdb_byte *const tempbuf = (gdb_byte *) alloca (sizeof_tempbuf);

	  if (tempbuf == NULL)
	    return TARGET_XFER_E_IO;

	  err = devctl (ctl_fd, DCMD_PROC_INFO, &procinfo,
			sizeof procinfo, 0);
	  if (err != EOK)
	    return TARGET_XFER_E_IO;

	  initial_stack = procinfo.initial_stack;

	  /* procfs is always 'self-hosted', no byte-order manipulation.  */
	  tempread = nto_read_auxv_from_initial_stack (initial_stack, tempbuf,
						       sizeof_tempbuf,
						       sizeof (auxv_t));
	  tempread = (int) (std::min<ULONGEST> ((ULONGEST) tempread, len) - offset);
	  memcpy (readbuf, tempbuf + offset, tempread);
	  *xfered_len = tempread;
	  return tempread ? TARGET_XFER_OK : TARGET_XFER_EOF;
	}
	/* Fallthru */
    default:
      return this->beneath ()->xfer_partial (object, annex,
					     readbuf, writebuf, offset, len,
					     xfered_len);
    }
}

/* Take a program previously attached to and detaches it.
   The program resumes execution and will no longer stop
   on signals, etc.  We'd better not have left any breakpoints
   in the program or it'll die when it hits one.  */
void
nto_procfs_target::detach (inferior *inf, int from_tty)
{
  target_announce_detach (from_tty);

  nto_release_held_threads ();
  nto_exec_breakpoints.clear ();
  nto_pending_bp_stop = false;

  /* Let the detached process continue when the procfs file is closed
     instead of killing it (create_inferior sets KLC).  */
  if (ctl_fd != -1)
    {
      uint32_t flag = _DEBUG_FLAG_KLC;
      devctl (ctl_fd, DCMD_PROC_CLEAR_FLAG, &flag, sizeof (flag), 0);
    }

  ::close (ctl_fd);
  ctl_fd = -1;

  switch_to_no_thread ();
  detach_inferior (inf);
  init_thread_list ();
  this->maybe_unpush_target ();
}

/* QNX procfs only allows changing debug breakpoints while the process
   is stopped.  When GDB inserts or removes a breakpoint while an async
   inferior is running, temporarily stop the process around the devctl
   call and then resume it, without reporting the temporary stop.  */

struct nto_temp_stop_state
{
  bool stopped = false;
  bool have_tid = false;
  pid_t pid = 0;
  pthread_t tid = 0;
};

static procfs_status
nto_wait_for_stop_status (void)
{
  procfs_status status;

  memset (&status, 0, sizeof (status));
  for (int i = 0; i < 1000; i++)
    {
      if (devctl (ctl_fd, DCMD_PROC_STATUS, &status, sizeof (status), 0)
	  != EOK)
	break;
      if (status.flags & _DEBUG_FLAG_ISTOP)
	break;
      usleep (1000);
    }
  return status;
}

static int
procfs_breakpoint (CORE_ADDR addr, int type, int size)
{
  procfs_break brk;

  brk.type = type;
  brk.addr = addr;
  brk.size = size;

  int err = devctl (ctl_fd, DCMD_PROC_BREAK, &brk, sizeof (brk), 0);
  if (err == EOK)
    return 0;

  procfs_status status;
  memset (&status, 0, sizeof (status));
  if (devctl (ctl_fd, DCMD_PROC_STATUS, &status, sizeof (status), 0) != EOK
      || (status.flags & _DEBUG_FLAG_ISTOP))
    return 1;

  /* Target is running asynchronously.  Stop it, update breakpoints,
     then resume with the same tracing configuration.  */
  struct nto_temp_stop_state saved;
  saved.pid = status.pid != 0 ? status.pid : current_inferior ()->pid;
  saved.tid = status.tid;
  saved.have_tid = status.tid != 0;

  err = devctl (ctl_fd, DCMD_PROC_STOP, NULL, 0, 0);
  if (err != EOK)
    return 1;

  status = nto_wait_for_stop_status ();
  if (!(status.flags & _DEBUG_FLAG_ISTOP))
    return 1;

  procfs_run saved_run = run;
  err = devctl (ctl_fd, DCMD_PROC_BREAK, &brk, sizeof (brk), 0);

  if (saved.have_tid)
    procfs_set_thread (ptid_t (saved.pid, 0, saved.tid));
  else if (status.tid != 0)
    procfs_set_thread (ptid_t (saved.pid, 0, status.tid));

  run = saved_run;
  run.flags &= ~(_DEBUG_RUN_CLRSIG | _DEBUG_RUN_CLRFLT | _DEBUG_RUN_STEP);
  run.flags |= _DEBUG_RUN_FAULT | _DEBUG_RUN_TRACE | _DEBUG_RUN_ARM;
  devctl (ctl_fd, DCMD_PROC_RUN, &run, sizeof (run), 0);

  if (err != EOK)
    return 1;
  return 0;
}

int
nto_procfs_target::insert_breakpoint (struct gdbarch *gdbarch,
				      struct bp_target_info *bp_tgt)
{
  bp_tgt->placed_address = bp_tgt->reqstd_address;
  auto it = nto_exec_breakpoints.find (bp_tgt->placed_address);
  if (it != nto_exec_breakpoints.end ())
    {
      /* The kernel has a single breakpoint entry per address, but GDB
	 can place several locations at the same address (for example a
	 user breakpoint and a step-resume breakpoint).  Refcount the
	 logical locations and only update the kernel on 0->1 and 1->0.  */
      it->second++;
      return 0;
    }
  int ret = procfs_breakpoint (bp_tgt->placed_address, _DEBUG_BREAK_EXEC, 0);
  if (ret == 0)
    nto_exec_breakpoints[bp_tgt->placed_address] = 1;
  return ret;
}

int
nto_procfs_target::remove_breakpoint (struct gdbarch *gdbarch,
				      struct bp_target_info *bp_tgt,
				      enum remove_bp_reason reason)
{
  auto it = nto_exec_breakpoints.find (bp_tgt->placed_address);
  if (it != nto_exec_breakpoints.end ())
    {
      if (it->second > 1)
	{
	  it->second--;
	  return 0;
	}
      nto_exec_breakpoints.erase (it);
    }
  if (nto_process_exited || ctl_fd == -1)
    return 0;
  return procfs_breakpoint (bp_tgt->placed_address, _DEBUG_BREAK_EXEC, -1);
}

int
nto_procfs_target::insert_hw_breakpoint (struct gdbarch *gdbarch,
					 struct bp_target_info *bp_tgt)
{
  bp_tgt->placed_address = bp_tgt->reqstd_address;
  int ret = procfs_breakpoint (bp_tgt->placed_address,
			       _DEBUG_BREAK_EXEC | _DEBUG_BREAK_HW, 0);
  if (ret == 0)
    nto_exec_breakpoints[bp_tgt->placed_address]++;
  return ret;
}

int
nto_procfs_target::remove_hw_breakpoint (struct gdbarch *gdbarch,
					 struct bp_target_info *bp_tgt)
{
  if (nto_process_exited || ctl_fd == -1)
    {
      auto it = nto_exec_breakpoints.find (bp_tgt->placed_address);
      if (it != nto_exec_breakpoints.end () && --it->second == 0)
	nto_exec_breakpoints.erase (it);
      return 0;
    }
  int ret = procfs_breakpoint (bp_tgt->placed_address,
			       _DEBUG_BREAK_EXEC | _DEBUG_BREAK_HW, -1);
  if (ret == 0)
    {
      auto it = nto_exec_breakpoints.find (bp_tgt->placed_address);
      if (it != nto_exec_breakpoints.end () && --it->second == 0)
	nto_exec_breakpoints.erase (it);
    }
  return ret;
}

void
nto_procfs_target::resume (ptid_t ptid, int step, enum gdb_signal signo)
{
  int signal_to_pass;
  procfs_status status;
  sigset_t *run_fault = (sigset_t *) (void *) &run.fault;

  if (inferior_ptid == null_ptid)
    return;

  nto_stop_consumed = false;

  {
    bool solo = (ptid != minus_one_ptid && ptid != null_ptid
		 && ptid.tid () != 0);
    ptid_t rptid = ptid;

    if (step)
      {
	/* _DEBUG_RUN_STEP operates on the selected thread, so make sure
	   that thread is the current QNX debug thread.  Other threads
	   remain stopped by the debugger.  */
	if (!solo)
	  rptid = inferior_ptid;
	nto_release_held_threads ();
      }
    else if (solo)
      {
	/* Solo continue (scheduler-locking, or an inferior call during a
	   breakpoint condition): freeze every other thread.  */
	nto_hold_other_threads (rptid.tid ());
      }
    else
      {
	/* Resuming all threads.  Make sure the current QNX debug thread
	   is not one which might exit immediately; prefer the main
	   thread (tid 1) if it is still present.  */
	nto_release_held_threads ();
	rptid = null_ptid;
	auto &tl = current_inferior ()->thread_list;
	for (thread_info &ti : tl)
	  if (ti.ptid.tid () == 1)
	    {
	      rptid = ti.ptid;
	      break;
	    }
	if (rptid == null_ptid && !tl.empty ())
	  rptid = tl.front ().ptid;
	if (rptid == null_ptid)
	  rptid = inferior_ptid;
      }

    if (rptid == null_ptid || rptid == minus_one_ptid)
      rptid = inferior_ptid;
    procfs_set_thread (rptid);

    /* The synthetic hit emulation is for a normal resume/jump/i-call
       that starts at a breakpoint address.  When delivering a signal,
       the signal must be allowed to run (and its handler/trampoline
       may lead back to a breakpoint at the interrupted PC).  */
    if (!step && signo == GDB_SIGNAL_0 && !nto_exec_breakpoints.empty ())
      {
	union
	{
	  procfs_greg greg;
	  char pad[sizeof (procfs_greg)];
	} reg;
	int regsize = 0;

	memset (&reg, 0, sizeof (reg));
	if (devctl (ctl_fd, DCMD_PROC_GETGREG, &reg, sizeof (reg),
		    &regsize) == EOK)
	  {
	    /* AArch64 general register set layout: gpr[32], then ELR.  */
	    CORE_ADDR pc;
	    memcpy (&pc, (char *) &reg + 32 * 8, sizeof (pc));
	    if (nto_exec_breakpoints.count (pc) != 0)
	      {
		nto_release_held_threads ();
		nto_pending_bp_stop = true;
		nto_pending_bp_ptid = rptid;
		return;
	      }
	  }
      }
  }

  /* QNX does not report which signal terminated a process.  Remember a
     passed signal so wait() can report signal termination.  SIGINT is
     commonly delivered to programs that catch it and later exit
     normally, so do not use it to infer termination status.  */
  if (signo == GDB_SIGNAL_INT)
    nto_last_passed_signal = GDB_SIGNAL_0;
  else
    nto_last_passed_signal = signo;

  run.flags = _DEBUG_RUN_FAULT | _DEBUG_RUN_TRACE;
  if (step)
    run.flags |= _DEBUG_RUN_STEP;

  sigemptyset (run_fault);
  sigaddset (run_fault, FLTBPT);
  sigaddset (run_fault, FLTTRACE);
  sigaddset (run_fault, FLTILL);
  sigaddset (run_fault, FLTPRIV);
  sigaddset (run_fault, FLTBOUNDS);
  sigaddset (run_fault, FLTIOVF);
  sigaddset (run_fault, FLTIZDIV);
  sigaddset (run_fault, FLTFPE);
  /* Peter V will be changing this at some point.  */
  sigaddset (run_fault, FLTPAGE);

  run.flags |= _DEBUG_RUN_ARM;

  signal_to_pass = gdb_signal_to_host (signo);

  if (signal_to_pass)
    {
      devctl (ctl_fd, DCMD_PROC_STATUS, &status, sizeof (status), 0);
      if ((status.why & (_DEBUG_WHY_SIGNALLED | _DEBUG_WHY_FAULTED))
	  && signal_to_pass == status.info.si_signo)
	{
	  /* The kernel already has this signal pending for the thread.
	     Do not send another copy: just let it be delivered without
	     reporting a fresh stop.  Sending a duplicate signal changes
	     the delivery point and can miss breakpoints on return from
	     the handler.  */
	  sigdelset (&run.trace, signal_to_pass);
	}
      else
	{
	  /* Replace a different pending stop signal/fault, or deliver
	     an explicitly requested signal.  */
	  pthread_t tid = inferior_ptid.tid ();
	  SignalKill (nto_node (), inferior_ptid.pid (),
		      tid != 0 ? tid : 0, signal_to_pass, 0, 0);
	  run.flags |= _DEBUG_RUN_CLRFLT | _DEBUG_RUN_CLRSIG;
	  sigdelset (&run.trace, signal_to_pass);
	}
    }
  else
    {
      /* Always clear the reported fault/stop reason so we do not stop
	 on it again immediately.  Do not clear pending signals unless
	 the previous stop was itself a signal stop: a signal (such as
	 an alarm) may arrive while the inferior is stopped at a
	 breakpoint or single-step trap, and clearing it here would
	 silently lose it.  */
      devctl (ctl_fd, DCMD_PROC_STATUS, &status, sizeof (status), 0);
      run.flags |= _DEBUG_RUN_CLRFLT;
      if ((status.flags & _DEBUG_FLAG_ISTOP)
	  && status.why == _DEBUG_WHY_SIGNALLED)
	run.flags |= _DEBUG_RUN_CLRSIG;
    }

  errno = devctl (ctl_fd, DCMD_PROC_RUN, &run, sizeof (run), 0);
  if (errno != EOK)
    {
      perror (_("run error!\n"));
      return;
    }
}

void
nto_procfs_target::mourn_inferior ()
{
  if (inferior_ptid != null_ptid)
    {
      nto_release_held_threads ();
      SignalKill (nto_node (), inferior_ptid.pid (), 0, SIGKILL, 0, 0);
      ::close (ctl_fd);
      ctl_fd = -1;
    }
  nto_held_threads.clear ();
  nto_exec_breakpoints.clear ();
  nto_pending_bp_stop = false;
  switch_to_no_thread ();
  init_thread_list ();
  inf_child_target::mourn_inferior ();
}

/* This function breaks up an argument string into an argument
   vector suitable for passing to execvp().
   E.g., on "run a b c d" this routine would get as input
   the string "a b c d", and as output it would fill in argv with
   the four arguments "a", "b", "c", "d".  The only additional
   functionality is simple quoting.  The gdb command:
	run a "b c d" f
   will fill in argv with the three args "a", "b c d", "e".  */
static void
breakup_args (char *scratch, char **argv)
{
  char *pp, *cp = scratch;
  char quoting = 0;

  for (;;)
    {
      /* Scan past leading separators.  */
      quoting = 0;
      while (*cp == ' ' || *cp == '\t' || *cp == '\n')
	cp++;

      /* Break if at end of string.  */
      if (*cp == '\0')
	break;

      /* Take an arg.  */
      if (*cp == '"')
	{
	  cp++;
	  quoting = strchr (cp, '"') ? 1 : 0;
	}

      *argv++ = cp;

      /* Scan for next arg separator.  */
      pp = cp;
      if (quoting)
	cp = strchr (pp, '"');
      if ((cp == NULL) || (!quoting))
	cp = strchr (pp, ' ');
      if (cp == NULL)
	cp = strchr (pp, '\t');
      if (cp == NULL)
	cp = strchr (pp, '\n');

      /* No separators => end of string => break.  */
      if (cp == NULL)
	{
	  pp = cp;
	  break;
	}

      /* Replace the separator with a terminator.  */
      *cp++ = '\0';
    }

  /* Execv requires a null-terminated arg vector.  */
  *argv = NULL;
}

/* Return true if this GDB process itself has address space layout
   randomization enabled.  QNX spawn() inherits the parent's ASLR setting,
   and SPAWN_ASLR_INVERT toggles it relative to the parent.  */

static bool
nto_self_has_aslr ()
{
  scoped_fd fd (::open ("/proc/self/as", O_RDONLY));
  procfs_info info;

  if (fd.get () < 0)
    return true;
  if (devctl (fd.get (), DCMD_PROC_INFO, &info, sizeof (info), 0) != EOK)
    return true;
  return (info.flags & _NTO_PF_ASLR) != 0;
}

void
nto_procfs_target::create_inferior (const char *exec_file,
				    const std::string &allargs,
				    char **env, int from_tty)
{
  struct inheritance inherit;
  pid_t pid;
  int flags, errn;
  char **argv, *args;
  const char *in = "", *out = "", *err = "";
  int fd, fds[3];
  sigset_t set, oldmask;
  struct inferior *inf;

  argv = (char **) xcalloc (allargs.size () / 2 + 3, sizeof (*argv));
  {
    const char *prog = exec_file;
    if (prog == NULL)
      prog = current_program_space->exec_filename ();
    if (prog == NULL)
      no_executable_specified_error ();
    argv[0] = xstrdup (prog);
  }

  args = xstrdup (allargs.c_str ());
  breakup_args (args, &argv[1]);

  argv = nto_parse_redirection (argv, &in, &out, &err);

  fds[0] = STDIN_FILENO;
  fds[1] = STDOUT_FILENO;
  fds[2] = STDERR_FILENO;

  /* If the user specified I/O via gdb's --tty= arg, use it, but only
     if the i/o is not also being specified via redirection.  */
  const std::string &inferior_tty = current_inferior ()->tty ();
  if (!inferior_tty.empty ())
    {
      if (!in[0])
	in = inferior_tty.c_str ();
      if (!out[0])
	out = inferior_tty.c_str ();
      if (!err[0])
	err = inferior_tty.c_str ();
    }

  if (in[0])
    {
      fd = ::open (in, O_RDONLY);
      if (fd == -1)
	perror (in);
      else
	fds[0] = fd;
    }
  if (out[0])
    {
      fd = ::open (out, O_WRONLY);
      if (fd == -1)
	perror (out);
      else
	fds[1] = fd;
    }
  if (err[0])
    {
      fd = ::open (err, O_WRONLY);
      if (fd == -1)
	perror (err);
      else
	fds[2] = fd;
    }

  /* Clear any pending SIGUSR1's but keep the behavior the same.  */
  signal (SIGUSR1, signal (SIGUSR1, SIG_IGN));

  sigemptyset (&set);
  sigaddset (&set, SIGUSR1);
  sigprocmask (SIG_UNBLOCK, &set, &oldmask);

  memset (&inherit, 0, sizeof (inherit));

  inherit.flags |= SPAWN_SETGROUP | SPAWN_HOLD;
  if (disable_randomization && nto_self_has_aslr ())
    inherit.flags |= SPAWN_ASLR_INVERT;
  inherit.pgroup = SPAWN_NEWPGROUP;

  /* QNX spawnp has no working-directory field in struct inheritance
     (the POSIX_SPAWN_SETCWD / posix_spawnattr_setcwd_np interface is
     only available through posix_spawn).  Temporarily change GDB's
     working directory around spawn so the child inherits the inferior
     cwd selected with "set cwd".  */
  std::string inferior_cwd = get_inferior_cwd ();
  std::string saved_cwd;
  bool restore_cwd = false;
  if (!inferior_cwd.empty ())
    {
      inferior_cwd = gdb_tilde_expand (inferior_cwd);
      char cwdbuf[PATH_MAX];
      if (getcwd (cwdbuf, sizeof (cwdbuf)) != nullptr)
	{
	  saved_cwd = cwdbuf;
	  restore_cwd = true;
	}
      if (chdir (inferior_cwd.c_str ()) < 0)
	{
	  int saved_errno = errno;
	  xfree (args);
	  sigprocmask (SIG_SETMASK, &oldmask, NULL);
	  error (_("Error setting inferior cwd to %s: %d (%s)"),
		 inferior_cwd.c_str (), saved_errno,
		 safe_strerror (saved_errno));
	}
    }

  pid = spawnp (argv[0], 3, fds, &inherit, argv, env);
  int spawn_errno = errno;
  if (restore_cwd && chdir (saved_cwd.c_str ()) < 0)
    warning (_("Error restoring GDB working directory to %s: %d (%s)"),
	     saved_cwd.c_str (), errno, safe_strerror (errno));
  errno = spawn_errno;
  xfree (args);

  sigprocmask (SIG_SETMASK, &oldmask, NULL);

  if (pid == -1)
    error (_("Error spawning %s: %d (%s)"), argv[0], errno,
	   safe_strerror (errno));

  if (fds[0] != STDIN_FILENO)
    ::close (fds[0]);
  if (fds[1] != STDOUT_FILENO)
    ::close (fds[1]);
  if (fds[2] != STDERR_FILENO)
    ::close (fds[2]);

  inf = current_inferior ();
  inferior_appeared (inf, pid);
  inf->attach_flag = false;
  if (!inf->target_is_pushed (this))
    inf->push_target (this);

  ptid_t ptid = do_attach (ptid_t (pid));
  nto_process_exited = false;
  update_thread_list ();
  switch_to_thread (current_inferior ()->find_thread (ptid));

  flags = _DEBUG_FLAG_KLC;	/* Kill-on-Last-Close flag.  */
  errn = devctl (ctl_fd, DCMD_PROC_SET_FLAG, &flags, sizeof (flags), 0);
  if (errn != EOK)
    {
      /* FIXME: expected warning?  */
      /* warning( "Failed to set Kill-on-Last-Close flag: errno = %d(%s)\n",
	 errn, safe_strerror(errn) ); */
    }
  target_terminal::init ();

  if (current_program_space->exec_bfd () != NULL
      || (current_program_space->symfile_object_file != NULL
	  && current_program_space->symfile_object_file->obfd != NULL))
    {
      /* Keep this set until the first shared-library event is processed
	 (see handle_solib_event).  The initial solib_create_inferior_hook
	 below can only see the dynamic loader because the child has not
	 finished exec'ing yet; the preloaded libraries are mapped at the
	 first loader event.  */
      current_inferior ()->in_initial_library_scan = true;
      solib_create_inferior_hook (0);
    }
}

void
nto_procfs_target::interrupt ()
{
  nto_interrupt_requested = true;
  devctl (ctl_fd, DCMD_PROC_STOP, NULL, 0, 0);
  if (is_async_p ())
    nto_event_pipe.mark ();
}

void
nto_procfs_target::stop (ptid_t ptid)
{
  nto_quiet_stop_requested = true;
  devctl (ctl_fd, DCMD_PROC_STOP, NULL, 0, 0);
  if (is_async_p ())
    nto_event_pipe.mark ();
}

void
nto_procfs_target::kill ()
{
  target_mourn_inferior (inferior_ptid);
}

/* Fill buf with regset and return devctl cmd to do the setting.  Return
   -1 if we fail to get the regset.  Store size of regset in regsize.  */
static int
get_regset (int regset, char *buf, int bufsize, int *regsize)
{
  int dev_get, dev_set;
  switch (regset)
    {
    case NTO_REG_GENERAL:
      dev_get = DCMD_PROC_GETGREG;
      dev_set = DCMD_PROC_SETGREG;
      break;

    case NTO_REG_FLOAT:
      dev_get = DCMD_PROC_GETFPREG;
      dev_set = DCMD_PROC_SETFPREG;
      break;

    case NTO_REG_ALT:
      dev_get = DCMD_PROC_GETALTREG;
      dev_set = DCMD_PROC_SETALTREG;
      break;

    case NTO_REG_SYSTEM:
    default:
      return -1;
    }
  if (devctl (ctl_fd, dev_get, buf, bufsize, regsize) != EOK)
    return -1;

  return dev_set;
}

void
nto_procfs_target::store_registers (struct regcache *regcache, int regno)
{
  union
  {
    procfs_greg greg;
    procfs_fpreg fpreg;
    procfs_altreg altreg;
  }
  reg;
  unsigned off;
  int len, regset, regsize, dev_set, err;
  char *data;
  ptid_t ptid = regcache->ptid ();

  if (ptid == null_ptid)
    return;
  procfs_set_thread (ptid);

  if (regno == -1)
    {
      for (regset = NTO_REG_GENERAL; regset < NTO_REG_END; regset++)
	{
	  dev_set = get_regset (regset, (char *) &reg,
				sizeof (reg), &regsize);
	  if (dev_set == -1)
	    continue;

	  if (nto_regset_fill (regcache, regset, (char *) &reg) == -1)
	    continue;

	  err = devctl (ctl_fd, dev_set, &reg, regsize, 0);
	  if (err != EOK)
	    gdb_printf (gdb_stderr,
			"Warning unable to write regset %d: %s\n",
			regno, safe_strerror (err));
	}
    }
  else
    {
      regset = nto_regset_id (regno);
      if (regset == -1)
	return;

      dev_set = get_regset (regset, (char *) &reg, sizeof (reg), &regsize);
      if (dev_set == -1)
	return;

      len = nto_register_area (regcache->arch (),
			       regno, regset, &off);

      if (len < 1)
	return;

      regcache->raw_collect (regno, (char *) &reg + off);

      err = devctl (ctl_fd, dev_set, &reg, regsize, 0);
      if (err != EOK)
	gdb_printf (gdb_stderr,
		    "Warning unable to write regset %d: %s\n", regno,
		    safe_strerror (err));
    }
}

/* Set list of signals to be handled in the target.  */

void
nto_procfs_target::pass_signals
  (gdb::array_view<const unsigned char> pass_signals)
{
  int signo;

  sigfillset (&run.trace);

  for (signo = 1; signo < NSIG; signo++)
    {
      int target_signo = gdb_signal_from_host (signo);
      if (target_signo < pass_signals.size () && pass_signals[target_signo])
	sigdelset (&run.trace, signo);
    }
}

const char *
nto_procfs_target::extra_thread_info (struct thread_info *ti)
{
  return nto_extra_thread_info (ti);
}

const char *
nto_procfs_target::thread_name (struct thread_info *ti)
{
  if (ti == nullptr || ti->priv == nullptr)
    return nullptr;
  nto_thread_info *pti = get_nto_thread_info (ti);
  if (pti->name.empty ())
    return nullptr;
  return pti->name.c_str ();
}

std::string
nto_procfs_target::pid_to_str (ptid_t ptid)
{
  int pid = ptid.pid ();
  int tid = ptid.tid ();

  if (tid > 1)
    return string_printf ("process %d (tid %d)", pid, tid);
  return string_printf ("process %d", pid);
}

/* Implement the "read_description" target_ops method.  */

const struct target_desc *
nto_procfs_target::read_description ()
{
  if (nto_read_description != nullptr)
    return nto_read_description ();
  return this->beneath ()->read_description ();
}

/* to_can_run implementation for "target procfs".  Note this really
  means "can this target be the default run target", which there can
  be only one, and we make it be "target native" like other ports.
  "target procfs <node>" wouldn't make sense as default run target, as
  it needs <node>.  */

bool
nto_procfs_target::can_run ()
{
  return true;
}

/* "target procfs".  */
static nto_procfs_target_procfs nto_procfs_ops;

/* "target native".  */
static nto_procfs_target_native nto_native_ops;

/* Create the "native" and "procfs" targets.  */

static void
nto_procfs_open (const char *arg, int from_tty)
{
  nto_procfs_ops.open (arg, from_tty);
  current_inferior ()->push_target (&nto_procfs_ops);
}

static void
init_procfs_targets (void)
{
  /* Register "target native".  This is the default run target.  */
  set_native_target (&nto_native_ops);
  add_target (nto_native_target_info, inf_child_open_target);

  /* Register "target procfs <node>".  */
  add_target (nto_procfs_target_info, nto_procfs_open);

  nto_is_nto_target = procfs_is_nto_target;
}

#define OSTYPE_NTO 1

INIT_GDB_FILE (procfs)
{
  sigset_t set;

  init_procfs_targets ();

  /* We use SIGUSR1 to gain control after we block waiting for a process.
     We use sigwaitevent to wait.  */
  sigemptyset (&set);
  sigaddset (&set, SIGUSR1);
  sigprocmask (SIG_BLOCK, &set, NULL);

  /* Initially, make sure all signals are reported.  */
  sigfillset (&run.trace);

  /* Stuff some information.  */
  nto_cpuinfo_flags = SYSPAGE_ENTRY (cpuinfo)->flags;
  nto_cpuinfo_valid = 1;

  add_info ("pidlist", procfs_pidlist, _("List processes and threads."));
  add_info ("meminfo", procfs_meminfo, _("Display memory information."));

}


/* QNX procfs accepts at most 8 bytes per watchpoint, but GDB may ask us
   to watch larger regions.  Split those into consecutive pieces.  */
static int
procfs_hw_watchpoint (CORE_ADDR addr, int len, enum target_hw_bp_type type,
		      bool insert)
{
  uint16_t brk_type;

  if (len <= 0)
    return -1;

  switch (type)
    {
    case hw_read:
      /* Fall back to memory-modify detection if hardware read
	 watchpoints are not supported by this kernel/CPU.  */
      brk_type = _DEBUG_BREAK_RDM;
      break;
    case hw_access:
      brk_type = _DEBUG_BREAK_RWM;
      break;
    default:			/* Modify.  */
      brk_type = _DEBUG_BREAK_WRM;
      break;
    }

  CORE_ADDR cur = addr;
  int remaining = len;
  while (remaining > 0)
    {
      int chunk = remaining > 8 ? 8 : remaining;
      procfs_break brk;

      memset (&brk, 0, sizeof (brk));
      brk.type = brk_type;
      brk.addr = cur;
      brk.size = insert ? chunk : -1;

      errno = devctl (ctl_fd, DCMD_PROC_BREAK, &brk, sizeof (brk), 0);
      if (errno != EOK)
	{
	  if (insert)
	    perror (_("Failed to set hardware watchpoint"));
	  /* Undo any pieces already inserted.  */
	  if (insert)
	    {
	      CORE_ADDR ucur = addr;
	      while (ucur < cur)
		{
		  int undo_len = (cur - ucur) > 8 ? 8 : (int) (cur - ucur);
		  procfs_break undo;
		  memset (&undo, 0, sizeof (undo));
		  undo.type = brk_type;
		  undo.addr = ucur;
		  undo.size = -1;
		  devctl (ctl_fd, DCMD_PROC_BREAK, &undo, sizeof (undo), 0);
		  ucur += undo_len;
		}
	    }
	  return -1;
	}
      cur += chunk;
      remaining -= chunk;
    }
  return 0;
}

int
nto_procfs_target::can_use_hw_breakpoint (enum bptype type,
					  int cnt, int othertype)
{
  return 1;
}

int
nto_procfs_target::region_ok_for_hw_watchpoint (CORE_ADDR addr, int len)
{
  /* QNX procfs rejects watchpoints on address 0 and a single watchpoint
     covers at most 8 bytes.  We split larger regions in
     procfs_hw_watchpoint().  */
  if (addr == 0 || len <= 0 || len > 32)
    return 0;
  return 1;
}

int
nto_procfs_target::remove_watchpoint (CORE_ADDR addr, int len,
					 enum target_hw_bp_type type,
					 struct expression *cond)
{
  return procfs_hw_watchpoint (addr, len, type, false);
}

int
nto_procfs_target::insert_watchpoint (CORE_ADDR addr, int len,
					 enum target_hw_bp_type type,
					 struct expression *cond)
{
  return procfs_hw_watchpoint (addr, len, type, true);
}

bool
nto_procfs_target::stopped_by_watchpoint ()
{
  /* NOTE: nto_stopped_by_watchpoint will be called ONLY while we are
     stopped due to a SIGTRAP.  This assumes gdb works in 'all-stop' mode;
     future gdb versions will likely run in 'non-stop' mode in which case
     we will have to store/examine statuses per thread in question.
     Until then, this will work fine.  */

  struct inferior *inf = current_inferior ();
  struct nto_inferior_data *inf_data;

  gdb_assert (inf != NULL);

  inf_data = nto_inferior_data (inf);

  return inf_data->stopped_flags
	 & (_DEBUG_FLAG_TRACE_RD
	    | _DEBUG_FLAG_TRACE_WR
	    | _DEBUG_FLAG_TRACE_MODIFY);
}
