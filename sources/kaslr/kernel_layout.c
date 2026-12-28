#define _DARWIN_C_SOURCE

#include "kernel_layout.h"

#include <mach-o/loader.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#define KRW_LC_DYLD_CHAINED_FIXUPS 0x80000034u
#define KRW_LC_FILESET_ENTRY 0x80000035u
#define KRW_CHAINED_PTR_64_KERNEL_CACHE 8u
#define KRW_MAX_SEGMENTS 32u
#define KRW_MAX_STRING_HITS 8u

typedef struct {
    const uint8_t *bytes;
    size_t length;
} KRWReader;

typedef struct {
    char name[17];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    int32_t initprot;
    size_t commandOffset;
    uint32_t sectionCount;
} KRWSegment;

typedef struct {
    KRWSegment segments[KRW_MAX_SEGMENTS];
    size_t segmentCount;
} KRWImage;

typedef struct {
    uint64_t address;
    uint64_t size;
} KRWSection;

typedef struct {
    KRWImage root;
    KRWImage kernel;
    KRWImage graphics;
    uint32_t aneGeneration;
} KRWCollection;

typedef struct {
    uint64_t control;
    uint64_t dataFromCode;
} KRWHostStats;

typedef struct {
    uint64_t countPointer;
    uint64_t tablePointer;
} KRWAperture;

static int KRWFail(char *reason, size_t reasonSize, const char *format, ...)
{
    if (reason && reasonSize) {
        va_list arguments;
        va_start(arguments, format);
        vsnprintf(reason, reasonSize, format, arguments);
        va_end(arguments);
    }
    return -1;
}

static bool KRWRange(const KRWReader *reader, uint64_t offset, uint64_t size)
{
    return offset <= reader->length && size <= reader->length - offset;
}

static bool KRWRead16(const KRWReader *reader, uint64_t offset,
                      uint16_t *value)
{
    if (!KRWRange(reader, offset, sizeof(*value))) return false;
    memcpy(value, reader->bytes + offset, sizeof(*value));
    return true;
}

static bool KRWRead32(const KRWReader *reader, uint64_t offset,
                      uint32_t *value)
{
    if (!KRWRange(reader, offset, sizeof(*value))) return false;
    memcpy(value, reader->bytes + offset, sizeof(*value));
    return true;
}

static bool KRWRead64(const KRWReader *reader, uint64_t offset,
                      uint64_t *value)
{
    if (!KRWRange(reader, offset, sizeof(*value))) return false;
    memcpy(value, reader->bytes + offset, sizeof(*value));
    return true;
}

static bool KRWAdd64(uint64_t left, uint64_t right, uint64_t *result)
{
    return !__builtin_add_overflow(left, right, result);
}

static bool KRWNameEquals(const char field[16], const char *name)
{
    char expected[16] = {0};
    size_t length = strlen(name);
    if (length >= sizeof(expected)) return false;
    memcpy(expected, name, length);
    return memcmp(field, expected, sizeof(expected)) == 0;
}

static void KRWCopyName(char output[17], const char input[16])
{
    memcpy(output, input, 16);
    output[16] = 0;
}

static int KRWParseImage(const KRWReader *reader, size_t fileoff,
                         KRWImage *image, char *reason, size_t reasonSize)
{
    memset(image, 0, sizeof(*image));
    if (!KRWRange(reader, fileoff, sizeof(struct mach_header_64))) {
        return KRWFail(reason, reasonSize,
                       "Mach-O header at 0x%zx exceeds kernelcache", fileoff);
    }
    struct mach_header_64 header;
    memcpy(&header, reader->bytes + fileoff, sizeof(header));
    if (header.magic != MH_MAGIC_64 ||
        !KRWRange(reader, fileoff + sizeof(header), header.sizeofcmds)) {
        return KRWFail(reason, reasonSize,
                       "invalid Mach-O header at 0x%zx", fileoff);
    }
    uint64_t cursor = fileoff + sizeof(header);
    const uint64_t commandsEnd = cursor + header.sizeofcmds;
    for (uint32_t index = 0; index < header.ncmds; ++index) {
        struct load_command command;
        if (!KRWRange(reader, cursor, sizeof(command))) {
            return KRWFail(reason, reasonSize,
                           "truncated Mach-O load command");
        }
        memcpy(&command, reader->bytes + cursor, sizeof(command));
        if (command.cmdsize < sizeof(command) ||
            command.cmdsize > commandsEnd - cursor) {
            return KRWFail(reason, reasonSize,
                           "invalid Mach-O load command size");
        }
        if (command.cmd == LC_SEGMENT_64) {
            if (command.cmdsize < sizeof(struct segment_command_64) ||
                image->segmentCount >= KRW_MAX_SEGMENTS) {
                return KRWFail(reason, reasonSize,
                               "invalid or excessive segment table");
            }
            struct segment_command_64 segment;
            memcpy(&segment, reader->bytes + cursor, sizeof(segment));
            uint64_t sectionBytes = 0;
            if (__builtin_mul_overflow((uint64_t)segment.nsects,
                                      sizeof(struct section_64),
                                      &sectionBytes) ||
                sizeof(segment) + sectionBytes > command.cmdsize) {
                return KRWFail(reason, reasonSize,
                               "segment section table exceeds command");
            }
            KRWSegment *output = &image->segments[image->segmentCount++];
            KRWCopyName(output->name, segment.segname);
            output->vmaddr = segment.vmaddr;
            output->vmsize = segment.vmsize;
            output->fileoff = segment.fileoff;
            output->filesize = segment.filesize;
            output->initprot = segment.initprot;
            output->commandOffset = (size_t)cursor;
            output->sectionCount = segment.nsects;
        }
        cursor += command.cmdsize;
    }
    if (cursor != commandsEnd) {
        return KRWFail(reason, reasonSize,
                       "Mach-O load command sizes do not add up");
    }
    return 0;
}

static const KRWSegment *KRWFindSegment(const KRWImage *image,
                                        const char *name)
{
    const KRWSegment *match = NULL;
    for (size_t index = 0; index < image->segmentCount; ++index) {
        if (strcmp(image->segments[index].name, name) != 0) continue;
        if (match) return NULL;
        match = &image->segments[index];
    }
    return match;
}

static int KRWFindSection(const KRWReader *reader,
                          const KRWSegment *segment,
                          const char *name,
                          KRWSection *section,
                          char *reason,
                          size_t reasonSize)
{
    size_t matches = 0;
    for (uint32_t index = 0; index < segment->sectionCount; ++index) {
        uint64_t offset = segment->commandOffset +
            sizeof(struct segment_command_64) +
            (uint64_t)index * sizeof(struct section_64);
        if (!KRWRange(reader, offset, sizeof(struct section_64))) {
            return KRWFail(reason, reasonSize,
                           "section record exceeds kernelcache");
        }
        struct section_64 source;
        memcpy(&source, reader->bytes + offset, sizeof(source));
        if (!KRWNameEquals(source.sectname, name)) continue;
        ++matches;
        section->address = source.addr;
        section->size = source.size;
    }
    if (matches != 1) {
        return KRWFail(reason, reasonSize,
                       "segment %s has %zu sections named %s",
                       segment->name, matches, name);
    }
    return 0;
}

static int KRWEntryName(const KRWReader *reader, uint64_t commandOffset,
                        uint32_t commandSize, const char **name,
                        uint64_t *memberFileoff)
{
    uint32_t nameOffset = 0;
    if (commandSize < 32 ||
        !KRWRead64(reader, commandOffset + 16, memberFileoff) ||
        !KRWRead32(reader, commandOffset + 24, &nameOffset) ||
        nameOffset >= commandSize) {
        return -1;
    }
    const uint8_t *start = reader->bytes + commandOffset + nameOffset;
    size_t available = commandSize - nameOffset;
    if (!memchr(start, 0, available)) return -1;
    *name = (const char *)start;
    return 0;
}

static int KRWParseCollection(const KRWReader *reader,
                              KRWCollection *collection,
                              char *reason,
                              size_t reasonSize)
{
    memset(collection, 0, sizeof(*collection));
    if (KRWParseImage(reader, 0, &collection->root,
                      reason, reasonSize) != 0) return -1;
    const struct mach_header_64 *header = (const void *)reader->bytes;
    uint64_t cursor = sizeof(*header);
    uint64_t commandsEnd = cursor + header->sizeofcmds;
    size_t kernelMatches = 0;
    size_t graphicsMatches = 0;
    size_t aneMatches = 0;
    size_t kernelFileoff = 0;
    size_t graphicsFileoff = 0;
    for (uint32_t index = 0; index < header->ncmds; ++index) {
        struct load_command command;
        memcpy(&command, reader->bytes + cursor, sizeof(command));
        if (command.cmd == KRW_LC_FILESET_ENTRY) {
            const char *name = NULL;
            uint64_t memberFileoff = 0;
            if (KRWEntryName(reader, cursor, command.cmdsize, &name,
                             &memberFileoff) != 0 ||
                memberFileoff > SIZE_MAX) {
                return KRWFail(reason, reasonSize,
                               "invalid fileset member command");
            }
            if (strcmp(name, "com.apple.kernel") == 0) {
                kernelFileoff = (size_t)memberFileoff;
                ++kernelMatches;
            } else if (strcmp(name,
                    "com.apple.iokit.IOMobileGraphicsFamily") == 0) {
                graphicsFileoff = (size_t)memberFileoff;
                ++graphicsMatches;
            } else if (strcmp(name,
                    "com.apple.driver.AppleH11ANEInterface") == 0) {
                collection->aneGeneration = KRWANEGenerationH11;
                ++aneMatches;
            } else if (strcmp(name,
                    "com.apple.driver.AppleH16ANEInterface") == 0) {
                collection->aneGeneration = KRWANEGenerationH16;
                ++aneMatches;
            }
        }
        cursor += command.cmdsize;
    }
    if (cursor != commandsEnd || kernelMatches != 1 ||
        graphicsMatches != 1 || aneMatches != 1) {
        return KRWFail(reason, reasonSize,
                       "required fileset members are not unique");
    }
    if (KRWParseImage(reader, kernelFileoff,
                      &collection->kernel, reason, reasonSize) != 0 ||
        KRWParseImage(reader, graphicsFileoff,
                      &collection->graphics, reason, reasonSize) != 0) {
        return -1;
    }
    return 0;
}

static bool KRWVMToFile(const KRWImage *image, uint64_t address,
                        uint64_t size, uint64_t *fileoff)
{
    for (size_t index = 0; index < image->segmentCount; ++index) {
        const KRWSegment *segment = &image->segments[index];
        if (address < segment->vmaddr) continue;
        uint64_t delta = address - segment->vmaddr;
        if (delta <= segment->filesize &&
            size <= segment->filesize - delta &&
            KRWAdd64(segment->fileoff, delta, fileoff)) return true;
    }
    return false;
}

static bool KRWVMRange(const KRWImage *image, uint64_t address, uint64_t size)
{
    for (size_t index = 0; index < image->segmentCount; ++index) {
        const KRWSegment *segment = &image->segments[index];
        if (address < segment->vmaddr) continue;
        uint64_t delta = address - segment->vmaddr;
        if (delta <= segment->vmsize && size <= segment->vmsize - delta) {
            return true;
        }
    }
    return false;
}

static int64_t KRWSignExtend(uint64_t value, unsigned bits)
{
    const uint64_t sign = UINT64_C(1) << (bits - 1);
    return (int64_t)((value ^ sign) - sign);
}

static bool KRWADRPPage(uint64_t pc, uint32_t instruction,
                        uint64_t *page, uint32_t *reg)
{
    if ((instruction & 0x9f000000u) != 0x90000000u) return false;
    uint64_t immediate = ((instruction >> 29) & 3u) |
        (((uint64_t)(instruction >> 5) & 0x7ffffu) << 2);
    *page = ((pc & ~UINT64_C(0xfff)) +
             ((uint64_t)KRWSignExtend(immediate, 21) << 12));
    *reg = instruction & 0x1fu;
    return true;
}

static bool KRWADRPAdd(uint64_t pc, uint32_t adrp, uint32_t add,
                       uint64_t *address)
{
    uint64_t page = 0;
    uint32_t reg = 0;
    if (!KRWADRPPage(pc, adrp, &page, &reg) ||
        (add & 0xff000000u) != 0x91000000u ||
        (add & 0x1fu) != reg || ((add >> 5) & 0x1fu) != reg) return false;
    uint64_t immediate = (add >> 10) & 0xfffu;
    if (add & (1u << 22)) immediate <<= 12;
    *address = page + immediate;
    return true;
}

static bool KRWADRPLoad(uint64_t pc, uint32_t adrp, uint32_t load,
                        uint64_t *address)
{
    uint64_t page = 0;
    uint32_t reg = 0;
    if (!KRWADRPPage(pc, adrp, &page, &reg) ||
        ((load >> 5) & 0x1fu) != reg) return false;
    uint32_t scale = 0;
    switch (load & 0xffc00000u) {
        case 0x39400000u: scale = 1; break;
        case 0xb9400000u: scale = 4; break;
        case 0xf9400000u: scale = 8; break;
        default: return false;
    }
    *address = page + ((uint64_t)((load >> 10) & 0xfffu) * scale);
    return true;
}

static uint32_t KRWCodeWord(const uint8_t *code, size_t offset)
{
    uint32_t value = 0;
    memcpy(&value, code + offset, sizeof(value));
    return value;
}

static int KRWFindHostStats(const KRWReader *reader,
                            const KRWSegment *text,
                            KRWHostStats *result,
                            char *reason,
                            size_t reasonSize)
{
    static const uint8_t legacySignature[8] = {
        0x08, 0x05, 0x80, 0x52, 0xe9, 0x7e, 0xa8, 0x9b,
    };
    if (!KRWRange(reader, text->fileoff, text->filesize)) {
        return KRWFail(reason, reasonSize,
                       "kernel __TEXT_EXEC exceeds file");
    }
    const uint8_t *code = reader->bytes + text->fileoff;
    size_t length = (size_t)text->filesize;
    size_t matches = 0;
    KRWHostStats candidate = {0};
    for (size_t offset = 20; offset + 20 <= length; offset += 4) {
        bool legacy = memcmp(code + offset, legacySignature,
                             sizeof(legacySignature)) == 0;
        bool x1 = KRWCodeWord(code, offset) == 0x2a1703e8u &&
            KRWCodeWord(code, offset + 12) == 0x5280050au &&
            KRWCodeWord(code, offset + 16) == 0x9b6a2508u;
        if (!legacy && !x1) continue;
        uint64_t pc = text->vmaddr + offset;
        uint64_t cache = 0;
        uint64_t backing = 0;
        bool decoded = legacy ?
            KRWADRPAdd(pc + 8, KRWCodeWord(code, offset + 8),
                       KRWCodeWord(code, offset + 12), &cache) :
            KRWADRPAdd(pc + 4, KRWCodeWord(code, offset + 4),
                       KRWCodeWord(code, offset + 8), &cache);
        decoded = decoded && KRWADRPAdd(
            pc - 20, KRWCodeWord(code, offset - 20),
            KRWCodeWord(code, offset - 16), &backing);
        if (!decoded) continue;
        ++matches;
        candidate.control = cache + 0x28;
        candidate.dataFromCode = backing + 8;
    }
    if (matches != 1) {
        return KRWFail(reason, reasonSize,
                       "HOST_VM_INFO64 signature count is %zu", matches);
    }
    *result = candidate;
    return 0;
}

static int KRWFindPIDHash(const KRWReader *reader,
                          const KRWSegment *text,
                          uint64_t *descriptor,
                          char *reason,
                          size_t reasonSize)
{
    static const uint32_t signature[9] = {
        0x4a404008u, 0x5286a5a9u, 0x72affd69u,
        0x1b097d08u, 0x4a483d08u, 0x5294d169u,
        0x72b08d89u, 0x1b097d08u, 0x4a484116u,
    };
    const uint8_t *code = reader->bytes + text->fileoff;
    size_t length = (size_t)text->filesize;
    size_t matches = 0;
    uint64_t candidate = 0;
    for (size_t offset = 0; offset + 18 * 4 <= length; offset += 4) {
        if (memcmp(code + offset, signature, sizeof(signature)) != 0) continue;
        uint64_t address = 0;
        if (!KRWADRPLoad(text->vmaddr + offset + 14 * 4,
                         KRWCodeWord(code, offset + 14 * 4),
                         KRWCodeWord(code, offset + 17 * 4),
                         &address)) continue;
        ++matches;
        candidate = address;
    }
    if (matches != 1) {
        return KRWFail(reason, reasonSize,
                       "PID hash signature count is %zu", matches);
    }
    *descriptor = candidate;
    return 0;
}

typedef struct {
    uint32_t value;
    uint32_t mask;
} KRWMaskedInstruction;

static int KRWFindAperture(const KRWReader *reader,
                           const KRWSegment *text,
                           KRWAperture *result,
                           char *reason,
                           size_t reasonSize)
{
    static const KRWMaskedInstruction pattern[] = {
        {0xd503245fu, 0xffffffffu}, {0x90000008u, 0x9f00001fu},
        {0x39400108u, 0xffc003ffu}, {0x36000008u, 0xfff8001fu},
        {0xb4000001u, 0xff00001fu}, {0x90000008u, 0x9f00001fu},
        {0xf9400108u, 0xffc003ffu}, {0xb9400108u, 0xffffffffu},
        {0x34000008u, 0xff00001fu}, {0xd2800009u, 0xffffffffu},
        {0x9000000au, 0x9f00001fu}, {0xf940014au, 0xffc003ffu},
        {0x9100414bu, 0xffffffffu}, {0x14000000u, 0xfc000000u},
        {0x91000529u, 0xffffffffu}, {0x9100616bu, 0xffffffffu},
        {0xf1000508u, 0xffffffffu}, {0x54000000u, 0xff00001fu},
    };
    const uint8_t *code = reader->bytes + text->fileoff;
    size_t length = (size_t)text->filesize;
    size_t patternSize = sizeof(pattern) / sizeof(pattern[0]);
    size_t matches = 0;
    KRWAperture candidate = {0};
    for (size_t offset = 0;
         offset + patternSize * 4 <= length; offset += 4) {
        bool match = true;
        for (size_t index = 0; index < patternSize; ++index) {
            if ((KRWCodeWord(code, offset + index * 4) &
                 pattern[index].mask) != pattern[index].value) {
                match = false;
                break;
            }
        }
        if (!match) continue;
        uint64_t pc = text->vmaddr + offset;
        uint64_t count = 0;
        uint64_t table = 0;
        if (!KRWADRPLoad(pc + 5 * 4,
                         KRWCodeWord(code, offset + 5 * 4),
                         KRWCodeWord(code, offset + 6 * 4), &count) ||
            !KRWADRPLoad(pc + 10 * 4,
                         KRWCodeWord(code, offset + 10 * 4),
                         KRWCodeWord(code, offset + 11 * 4), &table)) {
            continue;
        }
        ++matches;
        candidate.countPointer = count;
        candidate.tablePointer = table;
    }
    if (matches != 1) {
        return KRWFail(reason, reasonSize,
                       "physical-aperture signature count is %zu", matches);
    }
    *result = candidate;
    return 0;
}

static size_t KRWFindStringAddresses(const KRWReader *reader,
                                     const KRWImage *root,
                                     const uint8_t *value,
                                     size_t valueSize,
                                     uint64_t addresses[KRW_MAX_STRING_HITS])
{
    size_t count = 0;
    for (size_t segmentIndex = 0;
         segmentIndex < root->segmentCount; ++segmentIndex) {
        const KRWSegment *segment = &root->segments[segmentIndex];
        if (!KRWRange(reader, segment->fileoff, segment->filesize) ||
            segment->filesize < valueSize) continue;
        const uint8_t *bytes = reader->bytes + segment->fileoff;
        for (uint64_t offset = 0;
             offset + valueSize <= segment->filesize; ++offset) {
            if (bytes[offset] != value[0] ||
                memcmp(bytes + offset, value, valueSize) != 0) continue;
            if (count < KRW_MAX_STRING_HITS) {
                addresses[count] = segment->vmaddr + offset;
            }
            ++count;
        }
    }
    return count;
}

static bool KRWAddressInList(uint64_t address,
                             const uint64_t *addresses,
                             size_t count)
{
    for (size_t index = 0; index < count; ++index) {
        if (addresses[index] == address) return true;
    }
    return false;
}

static int KRWFindSocketDebug(const KRWReader *reader,
                              const KRWImage *root,
                              const KRWSegment *text,
                              uint64_t *debug,
                              char *reason,
                              size_t reasonSize)
{
    static const uint8_t string[] = "sbappendstream";
    uint64_t strings[KRW_MAX_STRING_HITS] = {0};
    size_t stringCount = KRWFindStringAddresses(
        reader, root, string, sizeof(string), strings);
    if (stringCount == 0 || stringCount > KRW_MAX_STRING_HITS) {
        return KRWFail(reason, reasonSize,
                       "sbappendstream string count is %zu", stringCount);
    }
    const uint8_t *code = reader->bytes + text->fileoff;
    size_t length = (size_t)text->filesize;
    size_t matches = 0;
    uint64_t candidate = 0;
    for (size_t offset = 20; offset + 8 <= length; offset += 4) {
        uint32_t adrp = KRWCodeWord(code, offset);
        if ((adrp & 0x9f00001fu) != 0x90000001u) continue;
        uint64_t target = 0;
        if (!KRWADRPAdd(text->vmaddr + offset, adrp,
                        KRWCodeWord(code, offset + 4), &target) ||
            !KRWAddressInList(target, strings, stringCount)) continue;

        // This reference is guarded by the exact queue-tail and 32-bit debug
        // flow used by sbappendstream. Requiring the complete flow prevents an
        // unrelated diagnostic string from becoming a writable global.
        if (KRWCodeWord(code, offset - 20) != 0xf9401a74u ||
            (KRWCodeWord(code, offset - 16) & 0x9f00001fu) != 0x90000017u ||
            (KRWCodeWord(code, offset - 12) & 0xffc003ffu) != 0xb94002e9u ||
            KRWCodeWord(code, offset - 8) != 0xaa1403e8u ||
            (KRWCodeWord(code, offset - 4) & 0xff00001fu) != 0x34000009u) {
            continue;
        }
        uint64_t address = 0;
        if (!KRWADRPLoad(text->vmaddr + offset - 16,
                         KRWCodeWord(code, offset - 16),
                         KRWCodeWord(code, offset - 12), &address)) continue;
        ++matches;
        candidate = address;
    }
    if (matches != 1) {
        return KRWFail(reason, reasonSize,
                       "socket debug signature count is %zu", matches);
    }
    *debug = candidate;
    return 0;
}

static int KRWFindSocketGlobals(const KRWReader *reader,
                                const KRWImage *root,
                                const KRWSegment *text,
                                KRWKernelLayout *layout,
                                char *reason,
                                size_t reasonSize)
{
    uint64_t pidHash = 0;
    uint64_t debug = 0;
    KRWAperture aperture = {0};
    if (KRWFindPIDHash(reader, text, &pidHash, reason, reasonSize) != 0 ||
        KRWFindAperture(reader, text, &aperture, reason, reasonSize) != 0 ||
        KRWFindSocketDebug(reader, root, text, &debug,
                           reason, reasonSize) != 0) return -1;
    if (!KRWVMRange(root, pidHash, 8) ||
        !KRWVMRange(root, aperture.countPointer, 8) ||
        !KRWVMRange(root, aperture.tablePointer, 8) ||
        !KRWVMRange(root, debug, 4)) {
        return KRWFail(reason, reasonSize,
                       "resolved socket global is outside BootKC mappings");
    }
    layout->socketPIDHashDescriptor = pidHash;
    layout->socketApertureCountPointer = aperture.countPointer;
    layout->socketApertureTablePointer = aperture.tablePointer;
    layout->socketDebug = debug;
    return 0;
}

static int KRWFindFixupCommand(const KRWReader *reader,
                               uint64_t *dataoff,
                               uint64_t *datasize,
                               char *reason,
                               size_t reasonSize)
{
    const struct mach_header_64 *header = (const void *)reader->bytes;
    uint64_t cursor = sizeof(*header);
    size_t matches = 0;
    for (uint32_t index = 0; index < header->ncmds; ++index) {
        struct load_command command;
        memcpy(&command, reader->bytes + cursor, sizeof(command));
        if (command.cmd == KRW_LC_DYLD_CHAINED_FIXUPS) {
            uint32_t offset = 0;
            uint32_t size = 0;
            if (command.cmdsize < 16 ||
                !KRWRead32(reader, cursor + 8, &offset) ||
                !KRWRead32(reader, cursor + 12, &size)) {
                return KRWFail(reason, reasonSize,
                               "truncated chained-fixup command");
            }
            *dataoff = offset;
            *datasize = size;
            ++matches;
        }
        cursor += command.cmdsize;
    }
    if (matches != 1 || !KRWRange(reader, *dataoff, *datasize)) {
        return KRWFail(reason, reasonSize,
                       "chained-fixup command count is %zu", matches);
    }
    return 0;
}

static int KRWResolveChainedPointers(const KRWReader *reader,
                                     const KRWImage *root,
                                     const uint64_t *addresses,
                                     uint64_t *values,
                                     size_t count,
                                     char *reason,
                                     size_t reasonSize)
{
    uint64_t desiredFileoffs[8] = {0};
    bool found[8] = {false};
    if (count == 0 || count > 8) {
        return KRWFail(reason, reasonSize,
                       "invalid chained-pointer request count");
    }
    for (size_t index = 0; index < count; ++index) {
        if (!KRWVMToFile(root, addresses[index], 8,
                         &desiredFileoffs[index])) {
            return KRWFail(reason, reasonSize,
                           "chained-pointer field is not file-backed");
        }
    }
    uint64_t dataoff = 0;
    uint64_t datasize = 0;
    if (KRWFindFixupCommand(reader, &dataoff, &datasize,
                            reason, reasonSize) != 0) return -1;
    uint32_t version = 0;
    uint32_t startsOffset = 0;
    if (datasize < 28 || !KRWRead32(reader, dataoff, &version) ||
        !KRWRead32(reader, dataoff + 4, &startsOffset) || version != 0) {
        return KRWFail(reason, reasonSize,
                       "unsupported chained-fixup header");
    }
    uint64_t starts = dataoff + startsOffset;
    uint32_t segmentCount = 0;
    if (!KRWRead32(reader, starts, &segmentCount) ||
        segmentCount > root->segmentCount ||
        !KRWRange(reader, starts + 4, (uint64_t)segmentCount * 4)) {
        return KRWFail(reason, reasonSize,
                       "invalid chained starts table");
    }
    uint64_t imageBase = UINT64_MAX;
    for (size_t index = 0; index < root->segmentCount; ++index) {
        if (root->segments[index].vmaddr < imageBase) {
            imageBase = root->segments[index].vmaddr;
        }
    }
    size_t foundCount = 0;
    for (uint32_t segmentIndex = 0;
         segmentIndex < segmentCount; ++segmentIndex) {
        uint32_t relative = 0;
        if (!KRWRead32(reader, starts + 4 + segmentIndex * 4,
                       &relative)) return KRWFail(reason, reasonSize,
                                                  "truncated chained starts");
        if (relative == 0) continue;
        uint64_t record = starts + relative;
        uint32_t recordSize = 0;
        uint16_t pageSize = 0;
        uint16_t pointerFormat = 0;
        uint64_t segmentOffset = 0;
        uint16_t pageCount = 0;
        if (!KRWRead32(reader, record, &recordSize) ||
            !KRWRead16(reader, record + 4, &pageSize) ||
            !KRWRead16(reader, record + 6, &pointerFormat) ||
            !KRWRead64(reader, record + 8, &segmentOffset) ||
            !KRWRead16(reader, record + 20, &pageCount) ||
            recordSize < 22 + (uint64_t)pageCount * 2 ||
            !KRWRange(reader, record, recordSize) || pageSize == 0 ||
            pointerFormat != KRW_CHAINED_PTR_64_KERNEL_CACHE) {
            return KRWFail(reason, reasonSize,
                           "unsupported chained segment record");
        }
        const KRWSegment *segment = &root->segments[segmentIndex];
        if (imageBase + segmentOffset != segment->vmaddr) {
            return KRWFail(reason, reasonSize,
                           "chained segment offset changed");
        }
        for (uint16_t pageIndex = 0; pageIndex < pageCount; ++pageIndex) {
            uint16_t start = 0;
            if (!KRWRead16(reader, record + 22 + pageIndex * 2, &start)) {
                return KRWFail(reason, reasonSize,
                               "truncated chained page table");
            }
            if (start == 0xffffu) continue;
            if (start & 0x8000u) {
                return KRWFail(reason, reasonSize,
                               "multi-start chained page is unsupported");
            }
            uint64_t pointer = segment->fileoff +
                (uint64_t)pageIndex * pageSize + start;
            uint64_t pageEnd = segment->fileoff +
                (uint64_t)(pageIndex + 1) * pageSize;
            uint64_t segmentEnd = segment->fileoff + segment->filesize;
            if (pageEnd > segmentEnd) pageEnd = segmentEnd;
            size_t steps = 0;
            while (pointer < pageEnd && steps++ <= pageSize / 4) {
                uint64_t raw = 0;
                if (!KRWRead64(reader, pointer, &raw)) {
                    return KRWFail(reason, reasonSize,
                                   "chained pointer exceeds kernelcache");
                }
                for (size_t index = 0; index < count; ++index) {
                    if (!found[index] && pointer == desiredFileoffs[index]) {
                        if (((raw >> 30) & 3u) != 0) {
                            return KRWFail(reason, reasonSize,
                                           "pointer uses another cache level");
                        }
                        values[index] = imageBase + (raw & 0x3fffffffu);
                        found[index] = true;
                        ++foundCount;
                    }
                }
                if (foundCount == count) return 0;
                uint64_t next = (raw >> 51) & 0xfffu;
                if (next == 0) break;
                pointer += next * 4;
            }
            if (steps > pageSize / 4 + 1) {
                return KRWFail(reason, reasonSize,
                               "chained pointer loop did not terminate");
            }
        }
    }
    return KRWFail(reason, reasonSize,
                   "required cache pointers are absent from fixups");
}

static int KRWCountScratchOwners(const KRWReader *reader,
                                 uint64_t scratch,
                                 uint64_t scratchSize,
                                 const char *expectedImage,
                                 const char *expectedSegment,
                                 size_t expectedCount,
                                 char *reason,
                                 size_t reasonSize)
{
    const struct mach_header_64 *header = (const void *)reader->bytes;
    uint64_t cursor = sizeof(*header);
    size_t owners = 0;
    size_t expectedOwners = 0;
    for (uint32_t index = 0; index < header->ncmds; ++index) {
        struct load_command command;
        memcpy(&command, reader->bytes + cursor, sizeof(command));
        if (command.cmd == KRW_LC_FILESET_ENTRY) {
            const char *name = NULL;
            uint64_t memberFileoff = 0;
            if (KRWEntryName(reader, cursor, command.cmdsize, &name,
                             &memberFileoff) != 0 ||
                memberFileoff > SIZE_MAX) {
                return KRWFail(reason, reasonSize,
                               "invalid fileset member during ownership check");
            }
            KRWImage member;
            if (KRWParseImage(reader, (size_t)memberFileoff, &member,
                              reason, reasonSize) != 0) return -1;
            for (size_t segmentIndex = 0;
                 segmentIndex < member.segmentCount; ++segmentIndex) {
                const KRWSegment *segment = &member.segments[segmentIndex];
                uint64_t segmentEnd = 0;
                uint64_t scratchEnd = 0;
                if (!KRWAdd64(segment->vmaddr, segment->vmsize, &segmentEnd) ||
                    !KRWAdd64(scratch, scratchSize, &scratchEnd)) {
                    return KRWFail(reason, reasonSize,
                                   "scratch ownership range overflow");
                }
                if (segment->vmsize == 0 || segmentEnd <= scratch ||
                    segment->vmaddr >= scratchEnd) continue;
                ++owners;
                if (expectedImage && expectedSegment &&
                    strcmp(name, expectedImage) == 0 &&
                    strcmp(segment->name, expectedSegment) == 0) {
                    ++expectedOwners;
                }
            }
        }
        cursor += command.cmdsize;
    }
    if (owners != expectedCount || expectedOwners != expectedCount) {
        return KRWFail(reason, reasonSize,
                       "scratch owner count changed (%zu, expected %zu)",
                       owners, expectedCount);
    }
    return 0;
}

static int KRWValidateScratchBytes(const KRWReader *reader,
                                   const KRWImage *root,
                                   uint64_t scratch,
                                   uint64_t scratchSize,
                                   char *reason,
                                   size_t reasonSize)
{
    const KRWSegment *container = NULL;
    for (size_t index = 0; index < root->segmentCount; ++index) {
        const KRWSegment *segment = &root->segments[index];
        uint64_t end = 0;
        uint64_t scratchEnd = 0;
        if (!KRWAdd64(segment->vmaddr, segment->vmsize, &end) ||
            !KRWAdd64(scratch, scratchSize, &scratchEnd)) continue;
        if (segment->vmaddr <= scratch && scratchEnd <= end) {
            if (container) {
                return KRWFail(reason, reasonSize,
                               "scratch has multiple root owners");
            }
            container = segment;
        }
    }
    if (!container || !(container->initprot & VM_PROT_WRITE)) {
        return KRWFail(reason, reasonSize,
                       "scratch is not inside one writable segment");
    }
    uint64_t fileoff = 0;
    if (!KRWVMToFile(root, scratch, scratchSize, &fileoff) ||
        !KRWRange(reader, fileoff, scratchSize)) {
        return KRWFail(reason, reasonSize,
                       "scratch is not file-backed for zero proof");
    }
    const uint8_t *bytes = reader->bytes + fileoff;
    for (uint64_t index = 0; index < scratchSize; ++index) {
        if (bytes[index] != 0) {
            return KRWFail(reason, reasonSize,
                           "scratch contains release-image data");
        }
    }
    return 0;
}

static bool KRWCanonicalStaticRange(uint64_t base, uint64_t size,
                                    uint64_t address, uint64_t length)
{
    uint64_t top = 0;
    uint64_t end = 0;
    return size != 0 && KRWAdd64(base, size, &top) &&
        KRWAdd64(address, length, &end) &&
        address >= base && end <= top;
}

int krw_kernel_layout_validate(const KRWKernelLayout *layout,
                               char *reason,
                               size_t reasonSize)
{
    if (!layout || layout->scratchSize != 0x3000 ||
        layout->hostVMInfo64Size != 0x1a0 ||
        (layout->aneGeneration != KRWANEGenerationH11 &&
         layout->aneGeneration != KRWANEGenerationH16) ||
        layout->traceRingCounter != layout->traceRingBase + 0x18000 ||
        layout->bulkReadAckControlBase !=
            layout->hostVMInfo64ControlBase + 0x28 ||
        layout->bulkReadControlBase !=
            layout->hostVMInfo64ControlBase + 0xf0) {
        return KRWFail(reason, reasonSize,
                       "kernel layout relationships are invalid");
    }
    const bool anySocketGlobal = layout->socketPIDHashDescriptor ||
        layout->socketApertureCountPointer ||
        layout->socketApertureTablePointer || layout->socketDebug;
    const bool allSocketGlobals = layout->socketPIDHashDescriptor &&
        layout->socketApertureCountPointer &&
        layout->socketApertureTablePointer && layout->socketDebug;
    if ((layout->staticKernelBase >> 40) == 0xffffff &&
        !allSocketGlobals) {
        return KRWFail(reason, reasonSize,
                       "socket carrier globals are incomplete");
    }
    if (anySocketGlobal && !allSocketGlobals) {
        return KRWFail(reason, reasonSize,
                       "optional socket globals are incomplete");
    }
    const struct {
        uint64_t address;
        uint64_t size;
    } ranges[] = {
        {layout->traceRingBase, 0x18000},
        {layout->traceRingCounter, 4},
        {layout->scratchBase, layout->scratchSize},
        {layout->hostVMInfo64ControlBase, 0x28},
        {layout->hostVMInfo64DataBase, layout->hostVMInfo64Size},
        {layout->bulkReadControlBase, 0x28},
        {layout->bulkReadDataBase, 4 * sizeof(uint32_t)},
        {layout->bulkReadAckControlBase, 0x28},
        {layout->bulkReadAckDataBase, 12 * sizeof(uint32_t)},
    };
    for (size_t index = 0; index < sizeof(ranges) / sizeof(ranges[0]);
         ++index) {
        if (!KRWCanonicalStaticRange(layout->staticKernelBase,
                                     layout->imageSize,
                                     ranges[index].address,
                                     ranges[index].size)) {
            return KRWFail(reason, reasonSize,
                           "kernel layout range %zu exceeds BootKC", index);
        }
    }
    if (allSocketGlobals &&
        (!KRWCanonicalStaticRange(layout->staticKernelBase,
                                  layout->imageSize,
                                  layout->socketPIDHashDescriptor, 8) ||
         !KRWCanonicalStaticRange(layout->staticKernelBase,
                                  layout->imageSize,
                                  layout->socketApertureCountPointer, 8) ||
         !KRWCanonicalStaticRange(layout->staticKernelBase,
                                  layout->imageSize,
                                  layout->socketApertureTablePointer, 8) ||
         !KRWCanonicalStaticRange(layout->staticKernelBase,
                                  layout->imageSize,
                                  layout->socketDebug, 4))) {
        return KRWFail(reason, reasonSize,
                       "socket carrier global exceeds BootKC");
    }
    return 0;
}

int krw_kernel_layout_resolve(const void *bytes,
                              size_t length,
                              KRWKernelLayout *layout,
                              char *reason,
                              size_t reasonSize)
{
    if (reason && reasonSize) reason[0] = 0;
    if (!bytes || !layout || length < sizeof(struct mach_header_64)) {
        return KRWFail(reason, reasonSize,
                       "kernel layout arguments are invalid");
    }
    memset(layout, 0, sizeof(*layout));
    const KRWReader reader = {bytes, length};
    KRWCollection collection;
    if (KRWParseCollection(&reader, &collection,
                           reason, reasonSize) != 0) return -1;

    const KRWSegment *kernelText =
        KRWFindSegment(&collection.kernel, "__TEXT");
    const KRWSegment *kernelExec =
        KRWFindSegment(&collection.kernel, "__TEXT_EXEC");
    const KRWSegment *kernelData =
        KRWFindSegment(&collection.kernel, "__DATA");
    const KRWSegment *linkinfo =
        KRWFindSegment(&collection.kernel, "__LINKINFO");
    const KRWSegment *graphicsData =
        KRWFindSegment(&collection.graphics, "__DATA");
    if (!kernelText || !kernelExec || !kernelData ||
        !linkinfo || !graphicsData) {
        return KRWFail(reason, reasonSize,
                       "required kernel or graphics segment is missing");
    }
    KRWSection common = {0};
    if (KRWFindSection(&reader, graphicsData, "__common", &common,
                       reason, reasonSize) != 0 || common.size < 0x18004) {
        return KRWFail(reason, reasonSize,
                       "graphics __common cannot hold the trace ring");
    }
    uint64_t commonEnd = 0;
    if (!KRWAdd64(common.address, common.size, &commonEnd)) {
        return KRWFail(reason, reasonSize,
                       "graphics __common range overflow");
    }
    layout->traceRingCounter = commonEnd - 4;
    layout->traceRingBase = layout->traceRingCounter - 0x18000;
    layout->staticKernelBase = kernelText->vmaddr;
    if (linkinfo->vmaddr <= kernelText->vmaddr) {
        return KRWFail(reason, reasonSize,
                       "kernel image boundary is invalid");
    }
    layout->imageSize = linkinfo->vmaddr - kernelText->vmaddr;
    layout->scratchSize = 0x3000;
    layout->hostVMInfo64Size = 0x1a0;
    layout->aneGeneration = collection.aneGeneration;

    const uint64_t addressPrefix = kernelText->vmaddr >> 40;
    if (collection.aneGeneration == KRWANEGenerationH11) {
        KRWSection bss = {0};
        if (KRWFindSection(&reader, kernelData, "__bss", &bss,
                           reason, reasonSize) != 0 ||
            kernelData->vmsize < layout->scratchSize) return -1;
        uint64_t dataEnd = 0;
        if (!KRWAdd64(kernelData->vmaddr, kernelData->vmsize, &dataEnd)) {
            return KRWFail(reason, reasonSize,
                           "kernel __DATA range overflow");
        }
        layout->scratchBase =
            (dataEnd - layout->scratchSize) & ~UINT64_C(0xfff);
        uint64_t bssEnd = 0;
        if (!KRWAdd64(bss.address, bss.size, &bssEnd) ||
            layout->scratchBase < bssEnd ||
            layout->scratchBase + layout->scratchSize > dataEnd ||
            KRWCountScratchOwners(&reader, layout->scratchBase,
                layout->scratchSize, "com.apple.kernel", "__DATA", 1,
                reason, reasonSize) != 0) return -1;
    } else if (collection.aneGeneration == KRWANEGenerationH16 &&
               addressPrefix == 0xfffffeu) {
        if (linkinfo->vmaddr < layout->scratchSize) {
            return KRWFail(reason, reasonSize,
                           "prelink scratch underflow");
        }
        layout->scratchBase = linkinfo->vmaddr - layout->scratchSize;
        if (KRWCountScratchOwners(&reader, layout->scratchBase,
                layout->scratchSize, NULL, NULL, 0,
                reason, reasonSize) != 0) return -1;
    } else if (collection.aneGeneration == KRWANEGenerationH16 &&
               addressPrefix == 0xffffffu) {
        layout->scratchBase =
            layout->traceRingCounter - layout->scratchSize;
        if (layout->scratchBase < layout->traceRingBase ||
            KRWCountScratchOwners(&reader, layout->scratchBase,
                layout->scratchSize,
                "com.apple.iokit.IOMobileGraphicsFamily", "__DATA", 1,
                reason, reasonSize) != 0) return -1;
    } else {
        return KRWFail(reason, reasonSize,
                       "ANE generation and kernel address band are unsupported");
    }
    if (KRWValidateScratchBytes(&reader, &collection.root,
            layout->scratchBase, layout->scratchSize,
            reason, reasonSize) != 0) return -1;

    KRWHostStats host = {0};
    if (KRWFindHostStats(&reader, kernelExec, &host,
                         reason, reasonSize) != 0) return -1;
    layout->hostVMInfo64ControlBase = host.control;
    layout->bulkReadAckControlBase = host.control + 0x28;
    layout->bulkReadControlBase = host.control + 0xf0;

    int socketStatus = KRWFindSocketGlobals(
        &reader, &collection.root, kernelExec, layout,
        addressPrefix == 0xffffffu ? reason : NULL,
        addressPrefix == 0xffffffu ? reasonSize : 0);
    if (socketStatus != 0 && addressPrefix == 0xffffffu) return -1;

    const uint64_t pointerFields[3] = {
        layout->hostVMInfo64ControlBase + 0x18,
        layout->bulkReadAckControlBase + 0x18,
        layout->bulkReadControlBase + 0x18,
    };
    uint64_t pointerValues[3] = {0};
    if (KRWResolveChainedPointers(&reader, &collection.root,
                                  pointerFields, pointerValues, 3,
                                  reason, reasonSize) != 0) return -1;
    layout->hostVMInfo64DataBase = pointerValues[0];
    layout->bulkReadAckDataBase = pointerValues[1];
    layout->bulkReadDataBase = pointerValues[2];
    if (layout->hostVMInfo64DataBase != host.dataFromCode) {
        return KRWFail(reason, reasonSize,
                       "host cache code and chained pointer disagree");
    }

    return krw_kernel_layout_validate(layout, reason, reasonSize);
}
