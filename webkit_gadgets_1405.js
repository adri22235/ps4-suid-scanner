// PS4 Firmware 14.05 WebKit ROP-Surface & Gadget RVA Catalog
// García Casado Security Research | Lead Researcher: Adrián García Casado (@adri22235)
// Research Lab: O Castro de Moreda, Monforte de Lemos / O Rañadoiro, Galicia
// Standard: ISO/IEC 29147 Coordinated Vulnerability Disclosure (CVD) & ISO/IEC 30111
// Target: Sony PlayStation 4 - Orbis OS FW 14.05 (Build J02702842 / 1400.Neko.ORBIS.Dist)
//
// ADDRESS SPACE NOTE:
// Every non-null offset below is a verified virtual RVA relative to module base
// inside PT_LOAD[0] (PF_R | PF_X, vaddr = 0x0, filesz = 0x03AD0460, file offset = 0x4000),
// empirically extracted from decrypted retail libSceNKWebKit.sprx (70,501,808 B,
// SHA-256 6fc032d3252bff5dc7ac057b98d4bc72a8c22ebed7a9c894cef41b9e0bc8cb05).
// To convert an RVA to a raw file offset in the decrypted .sprx, add 0x4000.
// (Prior 13.04–14.02 gadget tables recorded raw file offsets +0x4000 and placed
//  wk_XCHG_RAX_RSP_RET at 0x3f755a8 inside non-executable PT_SCE_DYNLIBDATA.)

(function (root, factory) {
  if (typeof define === 'function' && define.amd) {
    define([], factory);
  } else if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.webkit_gadgets_1405 = factory();
  }
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const webkit_gadgets_1405 = {
    // Core Execution Control & Stack Pivoting
    wk_RET                        : 0x00000032,  // ret (System V AMD64 alignment; file 0x00004032)
    wk_LEAVE_RET                  : 0x000B7DA1,  // leave; ret (77 hits in PT_LOAD[0] RX)
    wk_XCHG_RAX_RSP_RET           : null,        // 0 occurrences of xchg rax, rsp; ret in PT_LOAD[0] RX (1300.Neko & 1400.Neko)
    wk_PUSH_RDX_POP_RSP_RET       : 0x02AE81CA,  // push rdx; pop rsp; ret (52 5c c3; 1 hit in PT_LOAD[0] RX)

    // General Purpose Register Pop Primitives
    wk_POP_RAX_RET                : 0x0002EC83,  // pop rax; ret (387 hits)
    wk_POP_RBX_RET                : 0x0002033D,  // pop rbx; ret (410 hits)
    wk_POP_RCX_RET                : 0x00013E4B,  // pop rcx; ret (225 hits)
    wk_POP_RDX_RET                : 0x00181B00,  // pop rdx; ret (44 hits)
    wk_POP_RSI_RET                : 0x000BE855,  // pop rsi; ret (186 hits)
    wk_POP_RDI_RET                : 0x0000F7AD,  // pop rdi; ret (107 hits)
    wk_POP_RBP_RET                : 0x000000B6,  // pop rbp; ret (93,186 hits)
    wk_POP_RSP_RET                : 0x00014828,  // pop rsp; ret (244 hits)
    wk_POP_R8_RET                 : 0x01761991,  // pop r8; ret (41 58 c3; 44 total REX.B=1 hits, first 4758c3 at 0x001D8604)
    wk_POP_R9_RET                 : 0x007B3621,  // rex.WXB pop r9; ret (4b 59 c3; 3 total REX.B=1 hits, 4759c3 at 0x019F15A1)
    wk_POP_R12_RET                : 0x01F6E1C5,  // pop r12; ret (41 5c c3; 7 total REX.B=1 hits, first 475cc3 at 0x0066FDE3)
    wk_POP_R13_RET                : 0x01646672,  // rex.XB pop r13; ret (43 5d c3; 2 total REX.B=1 hits)
    wk_POP_R14_RET                : 0x00101B23,  // pop r14; ret (98 hits)
    wk_POP_R15_RET                : 0x0014232F,  // pop r15; ret (41 canonical 415fc3 hits)

    // Register Transfer & Memory Primitives
    wk_MOV_RAX_RDI_RET            : 0x00013E80,  // mov rax, rdi; ret (217 hits)
    wk_MOV_RDX_RAX_RET            : 0x00249FF9,  // mov rdx, rax; ret (5 hits)
    wk_MOV_QWORD_RDI_RAX_RET      : 0x0001F85B,  // mov [rdi], rax; ret (271 hits)
    wk_MOV_RAX_QWORD_RAX_RET      : 0x0003D4F9,  // mov rax, [rax]; ret (129 hits)
    wk_MOV_RAX_QWORD_RDI_RET      : 0x000FD680,  // mov rax, [rdi]; ret (27 hits)

    // Arithmetic & Logic Operations
    wk_ADD_RAX_RCX_RET            : 0x0042BCDC,  // add rax, rcx; ret (105 hits)
    wk_SUB_RAX_RCX_RET            : 0x0123F32C,  // sub rax, rcx; ret (2 hits)
    wk_XOR_RAX_RAX_RET            : 0x00378C56,  // xor rax, rax; ret (1 hit)
    wk_INC_RAX_RET                : 0x0124650C,  // inc rax; ret (3 hits)

    // Flow Redirection
    wk_JMP_RAX                    : 0x00000082,  // jmp rax (3,098 hits)
    wk_CALL_RAX                   : 0x00000041,  // call rax (1,169 hits)
    wk_JMP_RCX                    : 0x0000CA0B,  // jmp rcx (1,476 hits)

    // Compound Multi-Register Sequences
    wk_POP_R13_POP_R14_POP_R15_RET: 0x009A454F,  // pop r13; pop r14; pop r15; ret (4 hits)
    wk_POP_RBX_POP_RBP_RET        : 0x000051D6,  // pop rbx; pop rbp; ret (12,236 hits)

    // Forensic Metadata
    target_firmware               : "14.05",
    orbis_build_id                : "J02702842",
    webkit_branch                 : "1400.Neko.ORBIS.Dist",
    binary_source                 : "libSceNKWebKit.sprx",
    binary_sha256                 : "6fc032d3252bff5dc7ac057b98d4bc72a8c22ebed7a9c894cef41b9e0bc8cb05",
    address_space                 : "PT_LOAD[0] virtual RVA (file_offset - 0x4000)",
    pt_load_rx_file_offset        : 0x00004000,
    pt_load_rx_filesz             : 0x03AD0460,
    research_lab                  : "García Casado Security Research",
    author                        : "Adrián García Casado (@adri22235)"
  };

  return webkit_gadgets_1405;
}));
