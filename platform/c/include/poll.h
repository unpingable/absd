#ifndef ABSD_POLL_H
#define ABSD_POLL_H

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned long nfds_t;
struct pollfd {
    int fd;
    short events;
    short revents;
};

#define POLLIN   0x0001
#define POLLHUP  0x0010
#define POLLNVAL 0x0020

int poll(struct pollfd *, nfds_t, int);

#ifdef __cplusplus
}
#endif

#endif
