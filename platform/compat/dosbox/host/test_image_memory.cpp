#include <cassert>
#include <cstdio>
#include <cstring>
#include <memory>

#include "fdos_image.h"
#include "bios_disk.h"

void CMOS_SetRegister(Bitu, Bit8u) {}
Bit16u mem_readw(PhysPt) { return 1; }
void mem_writew(PhysPt, Bit16u) {}
void GFX_ShowMsg(char const *, ...) {}

int main() {
    std::unique_ptr<imageDisk> disk(ABSD_FDOS_CreateImage());
    assert(disk != nullptr);
    Bit32u heads, cylinders, sectors, size;
    disk->Get_Geometry(&heads, &cylinders, &sectors, &size);
    assert(heads == 2 && cylinders == 80 && sectors == 18 && size == 512);
    assert(disk->GetBiosType() == 4);
    unsigned char boot[512];
    assert(disk->Read_Sector(0, 0, 1, boot) == 0);
    assert(std::memcmp(boot, fdos_image, sizeof(boot)) == 0);
    assert(boot[510] == 0x55 && boot[511] == 0xaa);
    assert(disk->Read_AbsoluteSector(0, boot) == 0);
    assert(disk->Read_AbsoluteSector(2880, boot) == 0x05);
    unsigned char sector[512];
    assert(disk->Read_Sector(0, 0, 2, sector) == 0);
    assert(std::memcmp(sector, fdos_image + 512, sizeof(sector)) == 0);
    assert(disk->Read_Sector(1, 79, 18, sector) == 0);
    assert(std::memcmp(sector, fdos_image + 2879 * 512, sizeof(sector)) == 0);
    assert(disk->Read_Sector(0, 80, 1, sector) == 0x05);
    unsigned char changed[512];
    std::memset(changed, 0xa5, sizeof(changed));
    assert(disk->Write_AbsoluteSector(0, changed) == 0x05);
    assert(std::memcmp(boot, fdos_image, sizeof(boot)) == 0);

    FILE *file = std::tmpfile();
    assert(file != nullptr);
    const unsigned char expected[] = {1, 2, 3, 4};
    assert(std::fwrite(expected, 1, sizeof(expected), file) == sizeof(expected));
    imageDisk ordinary(file, (Bit8u *)"ordinary.img", 1440, false);
    unsigned char readback[512] = {};
    assert(ordinary.Read_AbsoluteSector(0, readback) == 0);
    assert(std::memcmp(readback, expected, sizeof(expected)) == 0);
    assert(ordinary.Write_AbsoluteSector(0, changed) == 0);
    assert(ordinary.Read_AbsoluteSector(0, readback) == 0);
    assert(std::memcmp(readback, changed, sizeof(readback)) == 0);
    return 0;
}
