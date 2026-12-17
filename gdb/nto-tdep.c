/* nto-tdep.c - general QNX Neutrino target functionality.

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

#include <sys/stat.h>
#include "nto-tdep.h"
#include "top.h"
#include "inferior.h"
#include "infrun.h"
#include "gdbarch.h"
#include "bfd.h"
#include "elf-bfd.h"
#include "solib-svr4.h"
#include "extract-store-integer.h"
#include "gdbcore.h"
#include "objfiles.h"
#include "source.h"
#include "inferior.h"
#include "progspace.h"
#include "gdbsupport/pathstuff.h"

#define QNX_NOTE_NAME	"QNX"
#define QNX_INFO_SECT_NAME "QNX_info"

#ifdef __CYGWIN__
#include <sys/cygwin.h>
#endif

#ifdef __CYGWIN__
static char default_nto_target[] = "C:\\QNXsdk\\target\\qnx6";
#elif defined(__sun__) || defined(linux)
static char default_nto_target[] = "";
#else
static char default_nto_target[] = "";
#endif

struct nto_target_ops current_nto_target;

static const registry<inferior>::key<struct nto_inferior_data>
  nto_inferior_data_reg;

static char *
nto_target (void)
{
  char *p = getenv ("QNX_TARGET");

#ifdef __CYGWIN__
  static char buf[PATH_MAX];
  if (p)
    cygwin_conv_path (CCP_WIN_A_TO_POSIX, p, buf, PATH_MAX);
  else
    cygwin_conv_path (CCP_WIN_A_TO_POSIX, default_nto_target, buf, PATH_MAX);
  return buf;
#else
  return p ? p : default_nto_target;
#endif
}

/* Take a string such as i386, rs6000, etc. and map it onto CPUTYPE_X86,
   CPUTYPE_PPC, etc. as defined in nto-share/dsmsgs.h.  */
int
nto_map_arch_to_cputype (const char *arch)
{
  /* QNX 8 uses the syspage_entry.type values from <sys/syspage.h>
     (SYSPAGE_VERSIONED | SYSPAGE_64BIT | arch).  */
  if (!strcmp (arch, "aarch64"))
    return 0x1101;		/* SYSPAGE_AARCH64 */
  if (!strcmp (arch, "x86_64"))
    return 0x1100;		/* SYSPAGE_X86_64 */
  if (!strcmp (arch, "i386") || !strcmp (arch, "x86"))
    return CPUTYPE_X86;
  if (!strcmp (arch, "rs6000") || !strcmp (arch, "powerpc"))
    return CPUTYPE_PPC;
  if (!strcmp (arch, "mips"))
    return CPUTYPE_MIPS;
  if (!strcmp (arch, "arm"))
    return CPUTYPE_ARM;
  if (!strcmp (arch, "sh"))
    return CPUTYPE_SH;
  return CPUTYPE_UNKNOWN;
}

static const char * const nto_native_solib_dirs[] = {
  "/proc/boot",
  "/lib",
  "/usr/lib",
  "/lib/dll",
  "/usr/photon/lib",
  "/usr/photon/dll",
  "/lib/dll/pci",
  NULL
};

int
nto_find_and_open_solib (const char *solib, unsigned o_flags,
			 gdb::unique_xmalloc_ptr<char> *temp_pathname)
{
  char *buf, *arch_path, *nto_root;
  const char *endian;
  const char *base;
  const char *arch;
  int arch_len, len, ret;
#define PATH_FMT \
  "%s/lib:%s/usr/lib:%s/usr/photon/lib:%s/usr/photon/dll:%s/lib/dll"

  nto_root = nto_target ();

  /* Native QNX debugging (inside a Neutrino box) has no QNX_TARGET
     sysroot; shared objects live in the running filesystem instead.  */
  if (nto_root[0] == '\0')
    {
      base = lbasename (solib);
      if (solib[0] == '/')
	{
	  ret = open (solib, o_flags, 0);
	  if (ret >= 0)
	    {
	      if (temp_pathname != NULL)
		*temp_pathname = gdb_realpath (solib);
	      return ret;
	    }
	}
      for (int i = 0; nto_native_solib_dirs[i] != NULL; i++)
	{
	  char path[PATH_MAX];

	  xsnprintf (path, sizeof (path), "%s/%s",
		     nto_native_solib_dirs[i], base);
	  ret = open (path, o_flags, 0);
	  if (ret >= 0)
	    {
	      if (temp_pathname != NULL)
		*temp_pathname = gdb_realpath (path);
	      return ret;
	    }
	}
      return -1;
    }
  if (strcmp (gdbarch_bfd_arch_info (current_inferior ()->arch ())->arch_name, "i386") == 0)
    {
      arch = "x86";
      endian = "";
    }
  else if (strcmp (gdbarch_bfd_arch_info (current_inferior ()->arch ())->arch_name,
		   "rs6000") == 0
	   || strcmp (gdbarch_bfd_arch_info (current_inferior ()->arch ())->arch_name,
		   "powerpc") == 0)
    {
      arch = "ppc";
      endian = "be";
    }
  else
    {
      arch = gdbarch_bfd_arch_info (current_inferior ()->arch ())->arch_name;
      endian = gdbarch_byte_order (current_inferior ()->arch ())
	       == BFD_ENDIAN_BIG ? "be" : "le";
    }

  /* In case nto_root is short, add strlen(solib)
     so we can reuse arch_path below.  */

  arch_len = (strlen (nto_root) + strlen (arch) + strlen (endian) + 2
	      + strlen (solib));
  arch_path = (char *) alloca (arch_len);
  if (nto_root[0] != '\0')
    xsnprintf (arch_path, arch_len, "%s/%s%s", nto_root, arch, endian);
  else
    arch_path[0] = '\0';

  len = strlen (PATH_FMT) + strlen (arch_path) * 5 + 1;
  buf = (char *) alloca (len);
  xsnprintf (buf, len, PATH_FMT, arch_path, arch_path, arch_path, arch_path,
	     arch_path);

  base = lbasename (solib);
  ret = openp (buf, (openp_flags) (OPF_TRY_CWD_FIRST | OPF_RETURN_REALPATH),
	       base, o_flags, temp_pathname);
  if (ret < 0 && base != solib)
    {
      xsnprintf (arch_path, arch_len, "/%s", solib);
      ret = open (arch_path, o_flags, 0);
      if (temp_pathname)
	{
	  if (ret >= 0)
	    *temp_pathname = gdb_realpath (arch_path);
	  else
	    temp_pathname->reset (NULL);
	}
    }
  return ret;
}

void
nto_init_solib_absolute_prefix (void)
{
  char buf[PATH_MAX * 2], arch_path[PATH_MAX];
  char *nto_root;
  const char *endian;
  const char *arch;

  nto_root = nto_target ();

  /* Native QNX debugging: the shared-link-map names are just basenames
     (ldqnx-64.so.2, libc.so.6, ...), so give GDB the standard Neutrino
     library directories as its default symbol search path.  Preserve a
     search path the user has already configured.  */
  if (nto_root[0] == '\0')
    {
      if (solib_search_path.empty ())
	{
	  /* The QNX loader stores only basenames in link_map l_name.
	     Search next to the main executable first (where the loader
	     found its rpath libraries), then the standard QNX library
	     directories.  */
	  std::string path;
	  const char *exe = current_program_space->exec_filename ();
	  if (exe != nullptr)
	    {
	      const char *slash = strrchr (exe, '/');
	      if (slash != nullptr)
		{
		  path.append (exe, slash - exe);
		  path.push_back (':');
		}
	    }
	  path += "/proc/boot:/lib:/usr/lib:/lib/dll:/usr/photon/lib:"
	    "/usr/photon/dll:/lib/dll/pci";
	  solib_search_path = path;
	}
      return;
    }
  if (strcmp (gdbarch_bfd_arch_info (current_inferior ()->arch ())->arch_name, "i386") == 0)
    {
      arch = "x86";
      endian = "";
    }
  else if (strcmp (gdbarch_bfd_arch_info (current_inferior ()->arch ())->arch_name,
		   "rs6000") == 0
	   || strcmp (gdbarch_bfd_arch_info (current_inferior ()->arch ())->arch_name,
		   "powerpc") == 0)
    {
      arch = "ppc";
      endian = "be";
    }
  else
    {
      arch = gdbarch_bfd_arch_info (current_inferior ()->arch ())->arch_name;
      endian = gdbarch_byte_order (current_inferior ()->arch ())
	       == BFD_ENDIAN_BIG ? "be" : "le";
    }

  xsnprintf (arch_path, sizeof (arch_path), "%s/%s%s", nto_root, arch, endian);

  xsnprintf (buf, sizeof (buf), "set solib-absolute-prefix %s", arch_path);
  execute_command (buf, 0);
}

char **
nto_parse_redirection (char *pargv[], const char **pin, const char **pout, 
		       const char **perr)
{
  char **argv;
  const char *in, *out, *err, *p;
  int argc, i, n;

  for (n = 0; pargv[n]; n++);
  if (n == 0)
    return NULL;
  in = "";
  out = "";
  err = "";

  argv = XCNEWVEC (char *, n + 1);
  argc = n;
  for (i = 0, n = 0; n < argc; n++)
    {
      p = pargv[n];
      if (*p == '>')
	{
	  p++;
	  if (*p)
	    out = p;
	  else
	    out = pargv[++n];
	}
      else if (*p == '<')
	{
	  p++;
	  if (*p)
	    in = p;
	  else
	    in = pargv[++n];
	}
      else if (*p++ == '2' && *p++ == '>')
	{
	  if (*p == '&' && *(p + 1) == '1')
	    err = out;
	  else if (*p)
	    err = p;
	  else
	    err = pargv[++n];
	}
      else
	argv[i++] = pargv[n];
    }
  *pin = in;
  *pout = out;
  *perr = err;
  return argv;
}

static CORE_ADDR
nto_truncate_ptr (CORE_ADDR addr)
{
  struct gdbarch *gdbarch = current_inferior ()->arch ();

  if (gdbarch_ptr_bit (gdbarch) == sizeof (CORE_ADDR) * 8)
    /* We don't need to truncate anything, and the bit twiddling below
       will fail due to overflow problems.  */
    return addr;
  else
    return addr & (((CORE_ADDR) 1 << gdbarch_ptr_bit (gdbarch)) - 1);
}

static Elf_Internal_Phdr *
find_load_phdr (bfd *abfd)
{
  Elf_Internal_Phdr *phdr;
  unsigned int i;

  if (!elf_tdata (abfd))
    return NULL;

  phdr = elf_tdata (abfd)->phdr;
  for (i = 0; i < elf_elfheader (abfd)->e_phnum; i++, phdr++)
    {
      if (phdr->p_type == PT_LOAD && (phdr->p_flags & PF_X))
	return phdr;
    }
  return NULL;
}

class nto_solib_ops : public svr4_solib_ops
{
public:
  using svr4_solib_ops::svr4_solib_ops;

  link_map_offsets *fetch_link_map_offsets () const override
  {
    static struct link_map_offsets lmo;
    static struct link_map_offsets *lmp = NULL;

    if (lmp == NULL)
      {
	lmp = &lmo;

	lmo.r_version_offset = 0;
	lmo.r_version_size = 4;
	lmo.r_map_offset = 8;
	lmo.r_brk_offset = 16;
	/* QNX's r_ldsomap is a link_map pointer, not a separate r_debug
	   structure, and the dynamic linker is already in the main chain.
	   Tell generic SVR4 code not to treat it as a separate namespace.  */
	lmo.r_ldsomap_offset = -1;
	lmo.r_next_offset = -1;

	lmo.link_map_size = 40;
	lmo.l_addr_offset = 0;
	lmo.l_name_offset = 8;
	lmo.l_ld_offset = 16;
	lmo.l_next_offset = 24;
	lmo.l_prev_offset = 32;
      }

    return lmp;
  }

  void relocate_section_addresses (solib &so, target_section *sec) const override
  {
    lm_info_svr4 *li = static_cast<lm_info_svr4 *> (so.lm_info.get ());

    /* QNX link maps store the load base in l_addr, but recent GDB SVR4
       code only initializes l_addr lazily in lm_addr_check().  Seed it
       so the generic SVR4 relocation (which also computes the complete
       shared object address range from the ELF program headers) works.  */
    if (!li->l_addr_p)
      {
	li->l_addr = li->l_addr_inferior;
	li->l_addr_p = true;
      }

    svr4_solib_ops::relocate_section_addresses (so, sec);
  }

  bool same (const solib &gdb, const solib &inferior) const override
  {
    lm_info_svr4 *lmg = static_cast<lm_info_svr4 *> (gdb.lm_info.get ());
    lm_info_svr4 *lmi = static_cast<lm_info_svr4 *> (inferior.lm_info.get ());

    if (lmg->l_addr_inferior != lmi->l_addr_inferior
	|| lmg->debug_base != lmi->debug_base)
      return false;

    const char *gdb_name = gdb.original_name.c_str ();
    const char *inferior_name = inferior.original_name.c_str ();
    if (strcmp (gdb_name, inferior_name) == 0)
      return true;

    /* GDB initially identifies the QNX dynamic linker via the
       executable's PT_INTERP name (/usr/lib/ldqnx-64.so.2, a symlink
       to /proc/boot/ldqnx-64.so.2).  The running loader's link map
       reports the canonical /proc/boot path.  Treat these as the same
       library so the internal shlib-event breakpoint in ldqnx is not
       disabled as belonging to an unloaded object.  */
    const char *gb = strrchr (gdb_name, '/');
    const char *ib = strrchr (inferior_name, '/');
    gb = gb != nullptr ? gb + 1 : gdb_name;
    ib = ib != nullptr ? ib + 1 : inferior_name;
    if (strncmp (gb, "ldqnx", 5) == 0 && strncmp (ib, "ldqnx", 5) == 0)
      return true;

    return svr4_solib_ops::same (gdb, inferior);
  }

  bool in_dynsym_resolve_code (CORE_ADDR pc) const override
  {
    if (in_plt_section (pc) || in_gnu_ifunc_stub (pc))
      return true;

    /* QNX lazy PLT resolution jumps into the dynamic linker's
       __bind_func / __resolve_func helpers in ldqnx rather than using
       a glibc-style _dl_runtime_resolve entry.  Treat the dynamic
       linker's code like the SVR4 interpreter text so stepping skips
       it.  */
    struct obj_section *sec = find_pc_section (pc);
    if (sec != nullptr && sec->objfile != nullptr
	&& sec->objfile->obfd != nullptr)
      {
	const char *name = bfd_get_filename (sec->objfile->obfd.get ());
	if (name != nullptr)
	  {
	    const char *base = lbasename (name);
	    if (strncmp (base, "ldqnx", 5) == 0)
	      return true;
	  }
      }
    return false;
  }
};

solib_ops_up
make_nto_solib_ops (program_space *pspace)
{
  return std::make_unique<nto_solib_ops> (pspace);
}

void
nto_dummy_supply_regset (struct regcache *regcache, char *regs)
{
  /* Do nothing.  */
}

static void
nto_sniff_abi_note_section (bfd *abfd, asection *sect, void *obj)
{
  const char *sectname;
  unsigned int sectsize;
  /* Buffer holding the section contents.  */
  char *note;
  unsigned int namelen;
  const char *name;
  const unsigned sizeof_Elf_Nhdr = 12;

  sectname = bfd_section_name (sect);
  sectsize = bfd_section_size (sect);

  if (sectsize > 128)
    sectsize = 128;

  if (sectname != NULL && strstr (sectname, QNX_INFO_SECT_NAME) != NULL)
    *(enum gdb_osabi *) obj = GDB_OSABI_QNXNTO;
  else if (sectname != NULL && strstr (sectname, "note") != NULL
	   && sectsize > sizeof_Elf_Nhdr)
    {
      note = XNEWVEC (char, sectsize);
      bfd_get_section_contents (abfd, sect, note, 0, sectsize);
      namelen = (unsigned int) bfd_h_get_32 (abfd, note);
      name = note + sizeof_Elf_Nhdr;
      if (sectsize >= namelen + sizeof_Elf_Nhdr
	  && namelen == sizeof (QNX_NOTE_NAME)
	  && 0 == strcmp (name, QNX_NOTE_NAME))
	*(enum gdb_osabi *) obj = GDB_OSABI_QNXNTO;

      XDELETEVEC (note);
    }
}

enum gdb_osabi
nto_elf_osabi_sniffer (bfd *abfd)
{
  enum gdb_osabi osabi = GDB_OSABI_UNKNOWN;

  bfd_map_over_sections (abfd,
			 nto_sniff_abi_note_section,
			 &osabi);

  return osabi;
}

static const char * const nto_thread_state_str[] =
{
  "DEAD",		/* 0  0x00 */
  "RUNNING",	/* 1  0x01 */
  "READY",	/* 2  0x02 */
  "STOPPED",	/* 3  0x03 */
  "SEND",		/* 4  0x04 */
  "RECEIVE",	/* 5  0x05 */
  "REPLY",	/* 6  0x06 */
  "STACK",	/* 7  0x07 */
  "WAITTHREAD",	/* 8  0x08 */
  "WAITPAGE",	/* 9  0x09 */
  "SIGSUSPEND",	/* 10 0x0a */
  "SIGWAITINFO",	/* 11 0x0b */
  "NANOSLEEP",	/* 12 0x0c */
  "MUTEX",	/* 13 0x0d */
  "CONDVAR",	/* 14 0x0e */
  "JOIN",		/* 15 0x0f */
  "INTR",		/* 16 0x10 */
  "SEM",		/* 17 0x11 */
  "WAITCTX",	/* 18 0x12 */
  "NET_SEND",	/* 19 0x13 */
  "NET_REPLY"	/* 20 0x14 */
};

const char *
nto_extra_thread_info (struct thread_info *ti)
{
  if (ti != NULL && ti->priv != NULL)
    {
      nto_thread_info *priv = get_nto_thread_info (ti);

      if (priv->state < ARRAY_SIZE (nto_thread_state_str))
	return nto_thread_state_str [priv->state];
    }
  return "";
}

void
nto_initialize_signals (void)
{
  /* We use SIG45 for pulses, or something, so nostop, noprint
     and pass them.  */
  enum gdb_signal sig45 = gdb_signal_from_name ("SIG45");
  if (sig45 != GDB_SIGNAL_UNKNOWN)
    {
      signal_stop_update (sig45, 0);
      signal_print_update (sig45, 0);
      signal_pass_update (sig45, 1);
    }

  /* By default we don't want to stop on these two, but we do want to pass.  */
#if defined(SIGSELECT)
  {
    enum gdb_signal s = gdb_signal_from_host (SIGSELECT);
    if (s != GDB_SIGNAL_UNKNOWN)
      {
	signal_stop_update (s, 0);
	signal_print_update (s, 0);
	signal_pass_update (s, 1);
      }
  }
#endif

#if defined(SIGPHOTON)
  {
    enum gdb_signal s = gdb_signal_from_host (SIGPHOTON);
    if (s != GDB_SIGNAL_UNKNOWN)
      {
	signal_stop_update (s, 0);
	signal_print_update (s, 0);
	signal_pass_update (s, 1);
      }
  }
#endif
}

/* Read AUXV from initial_stack.  */
LONGEST
nto_read_auxv_from_initial_stack (CORE_ADDR initial_stack, gdb_byte *readbuf,
				  LONGEST len, size_t sizeof_auxv_t)
{
  gdb_byte targ32[4]; /* For 32 bit target values.  */
  gdb_byte targ64[8]; /* For 64 bit target values.  */
  CORE_ADDR data_ofs = 0;
  ULONGEST anint;
  LONGEST len_read = 0;
  gdb_byte *buff;
  enum bfd_endian byte_order;
  int ptr_size;

  if (sizeof_auxv_t == 16)
    ptr_size = 8;
  else
    ptr_size = 4;

  /* Skip over argc, argv and envp... Comment from ldd.c:

     The startup frame is set-up so that we have:
     auxv
     NULL
     ...
     envp2
     envp1 <----- void *frame + (argc + 2) * sizeof(char *)
     NULL
     ...
     argv2
     argv1
     argc  <------ void * frame

     On entry to ldd, frame gives the address of argc on the stack.  */
  /* Read argc. 4 bytes on both 64 and 32 bit arches and luckily little
   * endian. So we just read first 4 bytes.  */
  if (target_read_memory (initial_stack + data_ofs, targ32, 4) != 0)
    return 0;

  byte_order = gdbarch_byte_order (current_inferior ()->arch ());

  anint = extract_unsigned_integer (targ32, sizeof (targ32), byte_order);

  /* Size of pointer is assumed to be 4 bytes (32 bit arch.) */
  data_ofs += (anint + 2) * ptr_size; /* + 2 comes from argc itself and
						NULL terminating pointer in
						argv.  */

  /* Now loop over env table:  */
  anint = 0;
  while (target_read_memory (initial_stack + data_ofs, targ64, ptr_size)
	 == 0)
    {
      if (extract_unsigned_integer (targ64, ptr_size, byte_order) == 0)
	anint = 1; /* Keep looping until non-null entry is found.  */
      else if (anint)
	break;
      data_ofs += ptr_size;
    }
  initial_stack += data_ofs;

  memset (readbuf, 0, len);
  buff = readbuf;
  while (len_read <= len-sizeof_auxv_t)
    {
      if (target_read_memory (initial_stack + len_read, buff, sizeof_auxv_t)
	  == 0)
	{
	  /* Both 32 and 64 bit structures have int as the first field.  */
	  const ULONGEST a_type
	    = extract_unsigned_integer (buff, sizeof (targ32), byte_order);

	  if (a_type == AT_NULL)
	    break;
	  buff += sizeof_auxv_t;
	  len_read += sizeof_auxv_t;
	}
      else
	break;
    }
  return len_read;
}

/* Return nto_inferior_data for the given INFERIOR.  If not yet created,
   construct it.  */

struct nto_inferior_data *
nto_inferior_data (struct inferior *const inferior)
{
  struct inferior *const inf = inferior ? inferior : current_inferior ();
  struct nto_inferior_data *inf_data;

  gdb_assert (inf != NULL);

  return &nto_inferior_data_reg.try_emplace (inf);
}
