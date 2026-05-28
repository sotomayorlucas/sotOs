#ifndef SOTFS_GRAPH_H
#define SOTFS_GRAPH_H

#include <stdint.h>
#include <stddef.h>

#define SOTFS_MAX_INODES   40  /* SP1 PR 5 · +8 over 32 · agent_deception.py + 3 honey + 8 .enc + st-hello.c + runmain.o, plus WAL-replay headroom */
#define SOTFS_MAX_EDGES    64  /* reduced from 128 for Phase 2 BSS budget */
#define SOTFS_MAX_BLOCKS   64  /* SP1 PR 5 · +16 over 48 · agent_deception.py (~30 blocks) + welcome + 2 honey + st-hello.c + runmain.o (7 blocks), plus WAL-replay churn headroom */
#define SOTFS_MAX_NAME     32
#define SOTFS_BLOCK_SIZE   512 /* reduced from 4096 for Phase 2 BSS budget */

typedef enum {
    SOTFS_KIND_FREE    = 0,
    SOTFS_KIND_FILE    = 1,
    SOTFS_KIND_DIR     = 2,
    SOTFS_KIND_SYMLINK = 3,
} sotfs_inode_kind_t;

typedef struct sotfs_inode {
    int                 id;            /* 0 = free */
    sotfs_inode_kind_t  kind;
    uint32_t            mode;
    uint32_t            size;
    uint32_t            generation;
    int                 nlink;
    uint8_t             functor_persistence;  /* γ · 0 = identity, 1 = F_persistence */
    uint8_t             _pad[3];              /* explicit pad for 4-byte alignment */
} sotfs_inode_t;

_Static_assert(sizeof(sotfs_inode_t) == 28, "sotfs_inode_t size · 24->28 in γ");

typedef struct sotfs_edge {
    int    id;
    int    parent_id;
    int    child_id;
    char   name[SOTFS_MAX_NAME];
    double curvature;   /* sotFS-η · Forman-Ricci · 0 = unmeasured */
} sotfs_edge_t;

typedef struct sotfs_block {
    int      id;
    int      file_id;
    uint32_t offset;
    uint32_t length;
    uint8_t  data[SOTFS_BLOCK_SIZE];
} sotfs_block_t;

typedef struct sotfs_graph {
    sotfs_inode_t inodes[SOTFS_MAX_INODES];
    sotfs_edge_t  edges[SOTFS_MAX_EDGES];
    sotfs_block_t blocks[SOTFS_MAX_BLOCKS];
    int           next_inode_hint;
    int           next_edge_hint;
    int           next_block_hint;
    int           root_id;
} sotfs_graph_t;

void sotfs_graph_init(sotfs_graph_t *g);
int  sotfs_alloc_inode(sotfs_graph_t *g, sotfs_inode_kind_t kind, uint32_t mode);
int  sotfs_alloc_edge(sotfs_graph_t *g, int parent_id, int child_id, const char *name);
int  sotfs_alloc_block(sotfs_graph_t *g, int file_id, uint32_t offset);
void sotfs_free_inode(sotfs_graph_t *g, int id);
void sotfs_free_edge(sotfs_graph_t *g, int id);
void sotfs_free_block(sotfs_graph_t *g, int id);
int  sotfs_find_edge(const sotfs_graph_t *g, int parent_id, const char *name);
int  sotfs_resolve_path(const sotfs_graph_t *g, const char *path);

#endif /* SOTFS_GRAPH_H */
