#ifndef ABSD_AUDIO_H
#define ABSD_AUDIO_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ABSD_AUDIO_RATE 48000
#define ABSD_AUDIO_FRAME_BYTES 4
#define ABSD_AUDIO_MAX_BYTES 1920

/* Call after acquiring the graphical lease. Returns 1 if ready, otherwise 0. */
int absd_audio_available(void);

/* Interleaved stereo S16_LE. Returns 0 or a negative ABSD error, -11 if full. */
int absd_audio_submit(const void *pcm, size_t bytes);

#ifdef __cplusplus
}
#endif

#endif
