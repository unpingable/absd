#include <cassert>
#include <cstring>

#include "cdrom_absd.cpp"

int main() {
    {
        CDROM_Interface_Image image(0);
        char path[] = "missing.iso";
        char upc[16] = "unchanged";
        unsigned char attr = 7;
        unsigned char track = 7;
        unsigned char index = 7;
        int first = 7;
        int last = 7;
        TMSF start{7, 7, 7};
        TMSF lead{7, 7, 7};
        TMSF relative{7, 7, 7};
        TMSF absolute{7, 7, 7};
        assert(!image.SetDevice(path, -1));
        assert(!image.GetUPC(attr, upc));
        assert(upc[0] == 0);
        assert(!image.GetAudioTracks(first, last, lead));
        assert(first == 0 && last == 0);
        assert(lead.min == 0 && lead.sec == 0 && lead.fr == 0);
        assert(!image.GetAudioTrackInfo(1, start, attr));
        assert(!image.GetAudioSub(attr, track, index, relative, absolute));
        assert(!image.PlayAudioSector(0, 1));
        assert(!image.PauseAudio(false));
        assert(!image.StopAudio());
        assert(!image.ReadSector(nullptr, false, 0));
        assert(!image.ReadSectors(0, false, 0, 1));
        assert(!image.HasDataTrack());
        assert(!image.LoadUnloadMedia(false));
        bool present = true;
        bool changed = true;
        bool open = true;
        assert(image.GetMediaTrayStatus(present, changed, open));
        assert(!present && !changed && !open);
        bool playing = true;
        bool paused = true;
        assert(image.GetAudioStatus(playing, paused));
        assert(!playing && !paused);
        assert(CDROM_Interface_Image::images[0] == &image);
    }
    assert(CDROM_Interface_Image::images[0] == nullptr);
    return 0;
}
