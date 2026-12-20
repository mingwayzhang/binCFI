# SPDX-License-Identifier: BSD-2-Clause
"""x86-64 ELF constants used across binCFI (values from the System V x86-64 psABI)."""

# Relocation types (R_X86_64_*) that matter for finding code pointers.
R_X86_64_NONE = 0
R_X86_64_64 = 1
R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_COPY = 5
R_X86_64_GLOB_DAT = 6
R_X86_64_JUMP_SLOT = 7
R_X86_64_RELATIVE = 8
R_X86_64_GOTPCREL = 9
R_X86_64_32 = 10
R_X86_64_32S = 11
R_X86_64_DTPMOD64 = 16
R_X86_64_DTPOFF64 = 17
R_X86_64_TPOFF64 = 18
R_X86_64_TLSDESC = 36
R_X86_64_IRELATIVE = 37
R_X86_64_GOTPCRELX = 41
R_X86_64_REX_GOTPCRELX = 42

# Relocations whose link-time result is an address inside this module (given the addend).
LOCAL_ADDRESS_RELOCS = frozenset({R_X86_64_RELATIVE, R_X86_64_IRELATIVE})

# Program header type of the binCFI record in rewritten files (in the PT_LOOS..PT_HIOS
# range; the bytes read "bCFI").
PT_BINCFI = 0x62434649

# Segment flags (p_flags).
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

# Section flags (sh_flags).
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

# Dynamic flags.
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

# GNU property note: x86 feature bits (GNU_PROPERTY_X86_FEATURE_1_AND).
GNU_PROPERTY_X86_FEATURE_1_IBT = 0x1
GNU_PROPERTY_X86_FEATURE_1_SHSTK = 0x2
