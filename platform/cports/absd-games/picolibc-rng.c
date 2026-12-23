#include <err.h>
#include <stdlib.h>

/* The ABSD process model starts new images and never clones this state. */
int
arc4random_fork_detect(void)
{
    return 0;
}

void
arc4random_abort(void)
{
    err(1, "getentropy");
}
