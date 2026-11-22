#include "common.h"

enum { PAGE = 0x50414745, LABEL = 0x4c41424c, CAPACITY = 24, QUEUES = 8 };
typedef struct Object Object;
typedef void (*Finisher)(Object *, uint64_t);
struct Object {
    uint32_t kind;
    uint32_t length;
    union {
        struct {
            unsigned char *ink;
            uint64_t finish;
            uint64_t stamp;
            unsigned char paper[96];
        } page;
        unsigned char label[120];
    } content;
};
typedef struct {
    uint64_t key;
    uint64_t sequence;
    Finisher reference;
    uint64_t ribbon;
    Object objects[CAPACITY];
} Cabinet;
typedef struct { Object *object; uint64_t number; } Spool;
_Static_assert(sizeof(Object) == 128, "object ABI");
_Static_assert(offsetof(Cabinet, objects) == 32, "cabinet ABI");
static Cabinet *cabinet;
static uint32_t occupied;
static Spool spool[QUEUES];

__attribute__((noinline))
static void ordinary_finish(Object *object, uint64_t number) {
    (void)object;
    printf("receipt %" PRIu64 ": ordinary copy complete\n", number);
}

__attribute__((used, noinline))
static void restoration_finish(Object *object, uint64_t number) {
    uint64_t required = rol64(cabinet->key + cabinet->ribbon, 17) ^
                        UINT64_C(0x726573746f726521) ^ number;
    if (object->length != 0 || object->content.page.stamp != required) {
        puts("restoration stamp rejected");
        return;
    }
    int fd = open("flag.txt", O_RDONLY | O_CLOEXEC);
    if (fd < 0) { puts("master roll missing"); return; }
    unsigned char buffer[192];
    ssize_t n = read(fd, buffer, sizeof(buffer));
    close(fd);
    if (n > 0) {
        puts("--- recovered master roll ---");
        write_all(1, buffer, (size_t)n);
        puts("\n--- end of roll ---");
    }
}

static uint64_t seal(Finisher fn) { return rol64((uintptr_t)fn ^ cabinet->key, 23); }
static Object *allocate(unsigned *index) {
    for (unsigned i = 0; i < CAPACITY; i++) {
        if (!(occupied & (1u << i))) {
            occupied |= 1u << i;
            *index = i;
            Object *p = &cabinet->objects[i];
            memset(p, 0, sizeof(*p));
            return p;
        }
    }
    return NULL;
}
static int slot(const char *text, unsigned *index) {
    return decimal(text, index) && *index < CAPACITY && (occupied & (1u << *index));
}
static void help(void) {
    puts("page HEX             : new thermal page, 1..96 bytes");
    puts("label WIDTH HEX      : new binary shelf label, 1..120 bytes; width 0..256");
    puts("queue SLOT           : reserve a print job for a page");
    puts("drop SLOT            : return a shelf slot");
    puts("preview JOB          : binary proof of the queued copy");
    puts("print JOB            : produce and finalize a queued copy");
    puts("shelves / jobs / help / quit");
}
static void create_page(char *hex) {
    unsigned char bytes[96];
    int n = hex ? decode_hex(hex, bytes, sizeof(bytes)) : -1;
    if (n <= 0) { puts("invalid page"); return; }
    unsigned index;
    Object *p = allocate(&index);
    if (!p) { puts("cabinet full"); return; }
    p->kind = PAGE;
    p->length = (unsigned)n;
    p->content.page.ink = p->content.page.paper;
    p->content.page.finish = seal(ordinary_finish);
    p->content.page.stamp = ++cabinet->sequence;
    memcpy(p->content.page.paper, bytes, (size_t)n);
    uint64_t routing = rol64((uintptr_t)p, 9) ^ cabinet->sequence;
    printf("page slot=%u serial=%" PRIu64 " routing=%016" PRIx64 "\n",
           index, cabinet->sequence, routing);
}
static void create_label(char *width, char *hex) {
    unsigned w;
    unsigned char bytes[120];
    int n = hex ? decode_hex(hex, bytes, sizeof(bytes)) : -1;
    if (!decimal(width, &w) || w > 256 || n <= 0) { puts("invalid label"); return; }
    unsigned index;
    Object *p = allocate(&index);
    if (!p) { puts("cabinet full"); return; }
    p->kind = LABEL;
    p->length = w;
    memcpy(p->content.label, bytes, (size_t)n);
    printf("label slot=%u\n", index);
}
static void queue_page(char *text) {
    unsigned index;
    if (!slot(text, &index) || cabinet->objects[index].kind != PAGE) {
        puts("not a page"); return;
    }
    for (unsigned j = 0; j < QUEUES; j++) {
        if (!spool[j].object) {
            spool[j].object = &cabinet->objects[index];
            spool[j].number = ++cabinet->sequence;
            printf("job=%u receipt=%" PRIu64 "\n", j, spool[j].number);
            return;
        }
    }
    puts("spool full");
}
static void produce(char *text, int final) {
    unsigned j;
    if (!decimal(text, &j) || j >= QUEUES || !spool[j].object) {
        puts("unknown job"); return;
    }
    Object *p = spool[j].object;
    if (p->length > 256) { puts("proof exceeds ribbon width"); return; }
    printf("proof %u\n", p->length);
    write_all(1, p->content.page.ink, p->length);
    write_all(1, "\n", 1);
    if (final) {
        uint64_t encoded = p->content.page.finish;
        Finisher fn = (Finisher)(uintptr_t)(ror64(encoded, 23) ^ cabinet->key);
        uint64_t number = spool[j].number;
        spool[j].object = NULL;
        fn(p, number);
    }
}
int main(void) {
    initialize_io();
    cabinet = calloc(1, sizeof(*cabinet));
    if (!cabinet) fatal("cabinet unavailable");
    random_bytes(&cabinet->key, sizeof(cabinet->key));
    random_bytes(&cabinet->ribbon, sizeof(cabinet->ribbon));
    cabinet->reference = ordinary_finish;
    puts("THERMAL ARCHIVE / night restoration shift");
    puts("The paper fades. The spool remembers. Type help.");
    sandbox();
    char line[1024];
    for (unsigned actions = 0; actions < 2048; actions++) {
        write_all(1, "archive> ", 9);
        if (!read_line(line, sizeof(line))) return 0;
        char *state;
        char *cmd = strtok_r(line, " \t", &state);
        if (!cmd) continue;
        char *a = strtok_r(NULL, " \t", &state);
        char *b = strtok_r(NULL, " \t", &state);
        char *extra = strtok_r(NULL, " \t", &state);
        if (extra) { puts("too many arguments"); continue; }
        if (!strcmp(cmd, "page") && !b) create_page(a);
        else if (!strcmp(cmd, "label")) create_label(a, b);
        else if (!strcmp(cmd, "queue") && !b) queue_page(a);
        else if (!strcmp(cmd, "drop") && !b) {
            unsigned i;
            if (!slot(a, &i)) puts("unknown slot");
            else { occupied &= ~(1u << i); puts("shelf slot returned"); }
        } else if (!strcmp(cmd, "preview") && !b) produce(a, 0);
        else if (!strcmp(cmd, "print") && !b) produce(a, 1);
        else if (!strcmp(cmd, "shelves") && !a) {
            for (unsigned i = 0; i < CAPACITY; i++)
                if (occupied & (1u << i)) printf("%u %s\n", i,
                    cabinet->objects[i].kind == PAGE ? "page" : "label");
        } else if (!strcmp(cmd, "jobs") && !a) {
            for (unsigned j = 0; j < QUEUES; j++)
                if (spool[j].object) printf("%u receipt=%" PRIu64 " pending\n", j, spool[j].number);
        } else if (!strcmp(cmd, "help") && !a) help();
        else if (!strcmp(cmd, "quit") && !a) return 0;
        else puts("unknown command");
    }
    puts("night shift over");
    return 0;
}
