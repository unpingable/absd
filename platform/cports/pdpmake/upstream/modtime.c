/* Restricted metadata consumer; archive members are unsupported. */
#include "make.h"
char *
splitlib(const char *name, char **member)
{
    if (strchr(name, '(') || strchr(name, ')'))
        error("archive members unsupported in restricted pdpmake: %s", name);
    *member = NULL;
    return xstrdup(name);
}
void
modtime(struct name *np)
{
    struct stat info;
    char *member, *name = splitlib(np->n_name, &member);
    np->n_tim = (struct timespec){0, 0};
    if (stat(name, &info) < 0) {
        if (errno != ENOENT) {
            np->n_meta = (struct pd_metadata){PD_ERROR, 0};
            error("metadata %s: %s", name, strerror(errno));
        }
        np->n_meta = (struct pd_metadata){PD_MISSING, 0};
    } else {
        if (!S_ISREG(info.st_mode) && !S_ISDIR(info.st_mode))
            error("unsupported file type for %s", name);
        np->n_tim.tv_sec = info.st_mtim.tv_sec;
        np->n_meta = (struct pd_metadata){
            info.st_mtim.tv_sec == 0 ? PD_UNKNOWN : PD_KNOWN,
            info.st_mtim.tv_sec};
    }
    free(name);
}
