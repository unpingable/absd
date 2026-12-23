#include "cdrom.h"

CDROM_Interface_Image *CDROM_Interface_Image::images[26] = {};

CDROM_Interface_Image::CDROM_Interface_Image(Bit8u unit) : subUnit(unit) {
    if (unit < 26) images[unit] = this;
}

CDROM_Interface_Image::~CDROM_Interface_Image() {
    if (subUnit < 26 && images[subUnit] == this) images[subUnit] = nullptr;
}

void CDROM_Interface_Image::InitNewMedia() {}

bool CDROM_Interface_Image::SetDevice(char *, int) { return false; }

bool CDROM_Interface_Image::GetUPC(unsigned char &attr, char *upc) {
    attr = 0;
    upc[0] = 0;
    return false;
}

bool CDROM_Interface_Image::GetAudioTracks(int &first, int &last, TMSF &lead) {
    first = 0;
    last = 0;
    lead = TMSF{0, 0, 0};
    return false;
}

bool CDROM_Interface_Image::GetAudioTrackInfo(int, TMSF &start, unsigned char &attr) {
    start = TMSF{0, 0, 0};
    attr = 0;
    return false;
}

bool CDROM_Interface_Image::GetAudioSub(unsigned char &attr, unsigned char &track, unsigned char &index,
                                        TMSF &relative, TMSF &absolute) {
    attr = track = index = 0;
    relative = TMSF{0, 0, 0};
    absolute = TMSF{0, 0, 0};
    return false;
}

bool CDROM_Interface_Image::GetAudioStatus(bool &playing, bool &paused) {
    playing = false;
    paused = false;
    return true;
}

bool CDROM_Interface_Image::GetMediaTrayStatus(bool &present, bool &changed, bool &open) {
    present = false;
    changed = false;
    open = false;
    return true;
}

bool CDROM_Interface_Image::PlayAudioSector(unsigned long, unsigned long) { return false; }
bool CDROM_Interface_Image::PauseAudio(bool) { return false; }
bool CDROM_Interface_Image::StopAudio() { return false; }
bool CDROM_Interface_Image::ReadSectors(PhysPt, bool, unsigned long, unsigned long) { return false; }
bool CDROM_Interface_Image::LoadUnloadMedia(bool) { return false; }
bool CDROM_Interface_Image::ReadSector(Bit8u *, bool, unsigned long) { return false; }
bool CDROM_Interface_Image::HasDataTrack() { return false; }

void CDROM_Image_Destroy(Section *) {}
void CDROM_Image_Init(Section *) {}
