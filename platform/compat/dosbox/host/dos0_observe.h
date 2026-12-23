#ifndef ABSD_DOS0_OBSERVE_H
#define ABSD_DOS0_OBSERVE_H

#include <stddef.h>
#include <stdint.h>
#include <string>

#ifdef __cplusplus
extern "C" {
#endif

void ABSD_DOS0_InstallFailureHooks(void);
void ABSD_DOS0_Started(uint16_t psp);
void ABSD_DOS0_End(uint16_t psp, unsigned char status, int tsr);
bool ABSD_DOS0_CaptureActive(void);
bool ABSD_DOS0_Write(uint16_t psp, const unsigned char *data, unsigned short size);
void ABSD_DOS0_Log(const char *text);
void ABSD_DOS0_FlushLogs(void);
void ABSD_DOS0_Fail(void);
void ABSD_DOS0_ForceEofQuit(void);
bool ABSD_DOS0_CanSucceed(void);
int ABSD_DOS0_ExitStatus(void);
int ABSD_DOS0_RefuseExec(const char *program, const char *path, const char *sentinel);
void ABSD_SDL_InputReady(void);

#ifdef __cplusplus
}
void ABSD_DOS0_Log(const std::string &text);
#endif

#endif
