/* Target-dependent code for QNX Neutrino on AArch64.

   Copyright (C) 2026 Free Software Foundation, Inc.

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

#include "arch/aarch64.h"
#include "aarch64-tdep.h"
#include "frame.h"
#include "extract-store-integer.h"
#include "gdbcore.h"
#include "osabi.h"
#include "regcache.h"
#include "regset.h"
#include "solib.h"
#include "solib-svr4.h"
#include "symtab.h"
#include "target.h"
#include "trad-frame.h"
#include "tramp-frame.h"

#include "nto-tdep.h"

/* QNX Neutrino AArch64 CPU context layout (see <aarch64/context.h>):

     struct aarch64_cpu_registers {
       uint64_t gpr[32];   // x0..x30, sp
       uint64_t elr;       // pc
       uint64_t pstate;    // cpsr
     };
     struct aarch64_fpu_registers {
       struct { uint64_t qlo, qhi; } reg[32];  // v0..v31
       uint32_t fpsr;
       uint32_t fpcr;
     };

   The layout matches the QNX target register set closely enough that
   we can map the GDB registers directly.  */

#define AARCH64_NTO_GREGSET_SIZE  (34 * 8)
#define AARCH64_NTO_FPREGSET_SIZE (32 * 16 + 8)

static void
aarch64_nto_supply_gregset (struct regcache *regcache, char *gregs)
{
  for (int i = 0; i <= AARCH64_CPSR_REGNUM; i++)
    regcache->raw_supply (i, gregs + i * 8);
}

static void
aarch64_nto_supply_fpregset (struct regcache *regcache, char *fpregs)
{
  for (int i = 0; i < 32; i++)
    regcache->raw_supply (AARCH64_V0_REGNUM + i, fpregs + i * 16);

  regcache->raw_supply (AARCH64_FPSR_REGNUM, fpregs + 32 * 16);
  regcache->raw_supply (AARCH64_FPCR_REGNUM, fpregs + 32 * 16 + 4);
}

static void
aarch64_nto_supply_regset (struct regcache *regcache, int regset, char *data)
{
  switch (regset)
    {
    case NTO_REG_GENERAL:
      aarch64_nto_supply_gregset (regcache, data);
      break;
    case NTO_REG_FLOAT:
      aarch64_nto_supply_fpregset (regcache, data);
      break;
    default:
      break;
    }
}

static int
aarch64_nto_regset_id (int regno)
{
  if (regno == -1)
    return NTO_REG_END;
  else if (regno <= AARCH64_CPSR_REGNUM)
    return NTO_REG_GENERAL;
  else if (regno <= AARCH64_FPCR_REGNUM)
    return NTO_REG_FLOAT;

  return -1;
}

static int
aarch64_nto_register_area (struct gdbarch *gdbarch, int regno,
			   int regset, unsigned *off)
{
  *off = 0;

  if (regset == NTO_REG_GENERAL)
    {
      if (regno == -1)
	return AARCH64_NTO_GREGSET_SIZE;

      if (regno < 0 || regno > AARCH64_CPSR_REGNUM)
	return 0;

      *off = regno * 8;
      return 8;
    }
  else if (regset == NTO_REG_FLOAT)
    {
      if (regno == -1)
	return AARCH64_NTO_FPREGSET_SIZE;

      if (regno >= AARCH64_V0_REGNUM && regno <= AARCH64_V31_REGNUM)
	{
	  *off = (regno - AARCH64_V0_REGNUM) * 16;
	  return 16;
	}
      if (regno == AARCH64_FPSR_REGNUM)
	{
	  *off = 32 * 16;
	  return 4;
	}
      if (regno == AARCH64_FPCR_REGNUM)
	{
	  *off = 32 * 16 + 4;
	  return 4;
	}
      return 0;
    }
  else if (regset == NTO_REG_ALT)
    return 0;

  return -1;
}

static int
aarch64_nto_regset_fill (const struct regcache *regcache, int regset,
			 char *data)
{
  if (regset == NTO_REG_GENERAL)
    {
      for (int i = 0; i <= AARCH64_CPSR_REGNUM; i++)
	regcache->raw_collect (i, data + i * 8);
      return 0;
    }
  else if (regset == NTO_REG_FLOAT)
    {
      for (int i = 0; i < 32; i++)
	regcache->raw_collect (AARCH64_V0_REGNUM + i, data + i * 16);

      regcache->raw_collect (AARCH64_FPSR_REGNUM, data + 32 * 16);
      regcache->raw_collect (AARCH64_FPCR_REGNUM, data + 32 * 16 + 4);
      return 0;
    }

  return -1;
}

/* Signal trampoline support.  On QNX Neutrino, the kernel creates a signal
   frame and the handler returns through __signalstub.  The saved context
   pointer is stored at sp + 0x38, and the mcontext starts at offset 0x30
   within the ucontext_t.  */

static void
aarch64_nto_sigframe_init (const struct tramp_frame *self,
			   const frame_info_ptr &this_frame,
			   struct trad_frame_cache *this_cache,
			   CORE_ADDR func)
{
  struct gdbarch *gdbarch = get_frame_arch (this_frame);
  enum bfd_endian byte_order = gdbarch_byte_order (gdbarch);
  CORE_ADDR sp = get_frame_register_unsigned (this_frame,
					      AARCH64_SP_REGNUM);
  gdb_byte buf[8];
  CORE_ADDR ucontext_ptr;
  CORE_ADDR sigctx;

  if (target_read_memory (sp + 0x38, buf, 8) != 0)
    return;

  ucontext_ptr = extract_unsigned_integer (buf, 8, byte_order);
  sigctx = ucontext_ptr + 0x30;

  for (int i = 0; i < 31; i++)
    trad_frame_set_reg_addr (this_cache, AARCH64_X0_REGNUM + i,
			     sigctx + i * 8);

  trad_frame_set_reg_addr (this_cache, AARCH64_SP_REGNUM,
			   sigctx + 31 * 8);
  trad_frame_set_reg_addr (this_cache, AARCH64_PC_REGNUM,
			   sigctx + 32 * 8);
  trad_frame_set_reg_addr (this_cache, AARCH64_CPSR_REGNUM,
			   sigctx + 33 * 8);

  for (int i = 0; i < 32; i++)
    {
      CORE_ADDR vaddr = sigctx + 0x110 + i * 16;

      trad_frame_set_reg_addr (this_cache, AARCH64_V0_REGNUM + i, vaddr);
    }

  trad_frame_set_reg_addr (this_cache, AARCH64_FPSR_REGNUM,
			   sigctx + 0x310);
  trad_frame_set_reg_addr (this_cache, AARCH64_FPCR_REGNUM,
			   sigctx + 0x314);

  /* Pseudo registers used by the AArch64 unwinder.  */
  int num_regs = gdbarch_num_regs (gdbarch);
  for (int i = 0; i < 32; i++)
    {
      CORE_ADDR vaddr = sigctx + 0x110 + i * 16;

      trad_frame_set_reg_addr (this_cache, num_regs + AARCH64_Q0_REGNUM + i,
			       vaddr);
      trad_frame_set_reg_addr (this_cache, num_regs + AARCH64_D0_REGNUM + i,
			       vaddr);
      trad_frame_set_reg_addr (this_cache, num_regs + AARCH64_S0_REGNUM + i,
			       vaddr);
      trad_frame_set_reg_addr (this_cache, num_regs + AARCH64_H0_REGNUM + i,
			       vaddr);
      trad_frame_set_reg_addr (this_cache, num_regs + AARCH64_B0_REGNUM + i,
			       vaddr);
    }

  trad_frame_set_id (this_cache, frame_id_build (sp, func));
}

static int
aarch64_nto_sigframe_validate (const struct tramp_frame *self,
			       const frame_info_ptr &this_frame,
			       CORE_ADDR *pc)
{
  const char *name = NULL;

  find_pc_partial_function (*pc, &name, NULL, NULL);
  if (name != NULL && strcmp (name, "__signalstub") == 0)
    return 1;

  return 0;
}

static const struct tramp_frame aarch64_nto_sigframe =
{
  SIGTRAMP_FRAME,
  4,
  {
    { TRAMP_SENTINEL_INSN, ULONGEST_MAX }
  },
  aarch64_nto_sigframe_init,
  aarch64_nto_sigframe_validate,
  NULL
};

/* Core file register set descriptions.  */

static const struct regcache_map_entry aarch64_nto_gregmap[] =
  {
    { 30, AARCH64_X0_REGNUM, 8 },	/* x0 ... x29 */
    { 1, AARCH64_LR_REGNUM, 8 },
    { 1, AARCH64_SP_REGNUM, 8 },
    { 1, AARCH64_PC_REGNUM, 8 },
    { 1, AARCH64_CPSR_REGNUM, 8 },
    { 0 }
  };

static const struct regcache_map_entry aarch64_nto_fpregmap[] =
  {
    { 32, AARCH64_V0_REGNUM, 16 },	/* v0 ... v31 */
    { 1, AARCH64_FPSR_REGNUM, 4 },
    { 1, AARCH64_FPCR_REGNUM, 4 },
    { 0 }
  };

static const struct regset aarch64_nto_gregset =
  {
    aarch64_nto_gregmap,
    regcache_supply_regset,
    regcache_collect_regset
  };

static const struct regset aarch64_nto_fpregset =
  {
    aarch64_nto_fpregmap,
    regcache_supply_regset,
    regcache_collect_regset
  };

static void
aarch64_nto_iterate_over_regset_sections (struct gdbarch *gdbarch,
					  iterate_over_regset_sections_cb *cb,
					  void *cb_data,
					  const struct regcache *regcache)
{
  cb (".reg", AARCH64_NTO_GREGSET_SIZE, AARCH64_NTO_GREGSET_SIZE,
      &aarch64_nto_gregset, NULL, cb_data);
  cb (".reg2", AARCH64_NTO_FPREGSET_SIZE, AARCH64_NTO_FPREGSET_SIZE,
      &aarch64_nto_fpregset, NULL, cb_data);
}

static const struct target_desc *
aarch64_nto_core_read_description (struct gdbarch *gdbarch,
				   struct target_ops *target, bfd *abfd)
{
  aarch64_features features;

  return aarch64_read_description (features);
}

static void
init_aarch64_nto_ops (void)
{
  nto_regset_id = aarch64_nto_regset_id;
  nto_supply_gregset = aarch64_nto_supply_gregset;
  nto_supply_fpregset = aarch64_nto_supply_fpregset;
  nto_supply_altregset = nto_dummy_supply_regset;
  nto_supply_regset = aarch64_nto_supply_regset;
  nto_register_area = aarch64_nto_register_area;
  nto_regset_fill = aarch64_nto_regset_fill;
  nto_fetch_link_map_offsets = NULL;
}

static void
aarch64_nto_init_abi (struct gdbarch_info info, struct gdbarch *gdbarch)
{
  aarch64_gdbarch_tdep *tdep = gdbarch_tdep<aarch64_gdbarch_tdep> (gdbarch);

  tdep->lowest_pc = 0x1000;

  init_aarch64_nto_ops ();

  /* Deal with QNX-specific signals.  */
  nto_initialize_signals ();

  /* QNX stops with the PC pointing at the breakpoint.  */
  set_gdbarch_decr_pc_after_break (gdbarch, 0);
  set_gdbarch_have_nonsteppable_watchpoint (gdbarch, 0);

  set_gdbarch_wchar_bit (gdbarch, 32);
  set_gdbarch_wchar_signed (gdbarch, 0);

  set_solib_svr4_ops (gdbarch, make_nto_solib_ops);

  tramp_frame_prepend_unwinder (gdbarch, &aarch64_nto_sigframe);

  set_gdbarch_iterate_over_regset_sections
    (gdbarch, aarch64_nto_iterate_over_regset_sections);
  set_gdbarch_core_read_description
    (gdbarch, aarch64_nto_core_read_description);
}

INIT_GDB_FILE (aarch64_nto_tdep)
{
  init_aarch64_nto_ops ();
  gdbarch_register_osabi (bfd_arch_aarch64, 0, GDB_OSABI_QNXNTO,
			  aarch64_nto_init_abi);
  gdbarch_register_osabi_sniffer (bfd_arch_aarch64, bfd_target_elf_flavour,
				  nto_elf_osabi_sniffer);
}
