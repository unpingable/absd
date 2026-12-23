#include "bios_disk.h"
#include "fdos_image.h"

imageDisk *ABSD_FDOS_CreateImage() {
    return new imageDisk(fdos_image, (Bit8u *)"FDOS.IMG", 1440, false);
}
