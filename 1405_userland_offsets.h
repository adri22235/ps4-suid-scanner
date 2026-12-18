#ifndef USERLAND_OFFSETS_1405_H_
#define USERLAND_OFFSETS_1405_H_

/*
 * PS4 Orbis OS FW 14.05 (Build J02702842) — Empirical Userland RVA Header
 * García Casado Security Research | Lead Researcher: Adrián García Casado (@adri22235)
 * Standard: ISO/IEC 29147 & ISO/IEC 30111
 *
 * All constants below are verified ELF64 PT_LOAD[0] (PF_R | PF_X, vaddr = 0x0,
 * file_offset = 0x4000) virtual RVAs extracted from decrypted retail 14.05 modules.
 * Ring-0 kernel offsets are intentionally omitted (no retail kernel_1405.elf dump).
 */

#define FW_1405_BUILD_ID "J02702842"
#define FW_1405_VERSION  "14.050.000"
#define FW_1405_SDK      "14.050.001"

/* libkernel.sprx (449,264 B, sha256: 0188a7f990f32ba4...) */
#define LIBKERNEL_1405_OPEN                         0x0000DD50ULL
#define LIBKERNEL_1405_CLOSE                        0x0000D950ULL
#define LIBKERNEL_1405_READ                         0x0000E0A0ULL
#define LIBKERNEL_1405_WRITE                        0x0000E610ULL
#define LIBKERNEL_1405_STAT                         0x00000850ULL
#define LIBKERNEL_1405_LSTAT                        0x00000890ULL
#define LIBKERNEL_1405_GETDENTS                     0x000011B0ULL
#define LIBKERNEL_1405_GETDIRENTRIES                0x00000F30ULL
#define LIBKERNEL_1405___ERROR                      0x00002C70ULL
#define LIBKERNEL_1405_PTHREAD_CREATE               0x00006D90ULL
#define LIBKERNEL_1405_SCE_KERNEL_GET_SW_VERSION    0x0001A850ULL

/* libkernel_web.sprx (448,824 B, sha256: 310ff4f108f41563...) */
#define LIBKERNEL_WEB_1405_OPEN                     0x0000E020ULL
#define LIBKERNEL_WEB_1405_CLOSE                    0x00007DE0ULL
#define LIBKERNEL_WEB_1405_READ                     0x00029A10ULL
#define LIBKERNEL_WEB_1405_WRITE                    0x00011520ULL
#define LIBKERNEL_WEB_1405_STAT                     0x0002BE40ULL
#define LIBKERNEL_WEB_1405_LSTAT                    0x0002B720ULL
#define LIBKERNEL_WEB_1405_GETDENTS                 0x0002C470ULL
#define LIBKERNEL_WEB_1405_GETDIRENTRIES            0x0002D750ULL
#define LIBKERNEL_WEB_1405___ERROR                  0x00025E70ULL
#define LIBKERNEL_WEB_1405_PTHREAD_CREATE           0x000214D0ULL
#define LIBKERNEL_WEB_1405_SYS_GETPID               0x0002CB60ULL

/* libkernel_sys.sprx (454,592 B, sha256: 96a48fba99acb4fb...) */
#define LIBKERNEL_SYS_1405_OPEN                     0x0000E8C0ULL
#define LIBKERNEL_SYS_1405_CLOSE                    0x0000E4C0ULL
#define LIBKERNEL_SYS_1405_READ                     0x0000EC10ULL
#define LIBKERNEL_SYS_1405_WRITE                    0x0000F180ULL
#define LIBKERNEL_SYS_1405_STAT                     0x00000980ULL
#define LIBKERNEL_SYS_1405_LSTAT                    0x000009C0ULL
#define LIBKERNEL_SYS_1405_GETDENTS                 0x00001480ULL
#define LIBKERNEL_SYS_1405_GETDIRENTRIES            0x00001180ULL
#define LIBKERNEL_SYS_1405___ERROR                  0x000037E0ULL
#define LIBKERNEL_SYS_1405_PTHREAD_CREATE           0x00007900ULL

/* libc.sprx (1,388,944 B, sha256: 10462926ff3840c9...) */
#define LIBC_1405_MALLOC                            0x00027950ULL
#define LIBC_1405_FREE                              0x00027960ULL
#define LIBC_1405_MEMCMP                            0x0003A9D0ULL
#define LIBC_1405_MEMCPY                            0x0001C850ULL
#define LIBC_1405_MEMSET                            0x0001D0D0ULL
#define LIBC_1405_PRINTF                            0x0000C290ULL
#define LIBC_1405_SNPRINTF                          0x000105F0ULL
#define LIBC_1405_STRLEN                            0x0001D300ULL
#define LIBC_1405_STRSTR                            0x00010BB0ULL

#endif /* USERLAND_OFFSETS_1405_H_ */
