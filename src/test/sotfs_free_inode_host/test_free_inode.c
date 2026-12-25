/* test_free_inode.c -- sotfs_free_inode with an id that names no inode touches nothing (S-001).
 *
 * The inode table is the first thing in the graph, so the slot "before the first" is memory in front of the graph itself.  The graph
 * here sits behind two inodes' worth of guard bytes: freeing id 0, a negative id or one past the table must leave the guard, every
 * byte of the graph and the topology count as they were.  Freeing an inode that exists must still clear its slot and count once.
 *
 * -DMUT_SOTFS_FREE_INODE_UNGUARDED (the clearing outside the guard, as it was) must make it fail. */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "sotfs/graph.h"

unsigned long sotfs_graph_topology_gen(void);

static struct { uint8_t before[2 * sizeof(sotfs_inode_t)]; sotfs_graph_t g; } box;
static sotfs_graph_t was;
static int fails;
sotfs_graph_t *backends_sotfs_get_graph(void) { return &box.g; }	/* what the curvature code asks the Linux layer for; here there is one graph */
#define CHK(c, w) do { if (!(c)) { printf("[sotfs-free-inode] FAIL · %s\n", w); fails++; } } while (0)

int
main(void)
{
	static const int bad[] = { 0, -1, SOTFS_MAX_INODES + 1, INT_MAX, INT_MIN };
	sotfs_graph_t *g = &box.g;
	unsigned long gen;
	int id;

	memset(box.before, 0xA5, sizeof(box.before));
	sotfs_graph_init(g);
	id = sotfs_alloc_inode(g, SOTFS_KIND_FILE, 0644);
	CHK(id > 0 && id <= SOTFS_MAX_INODES && g->inodes[id - 1].id == id, "an inode can be allocated");

	/* an inode that exists: its slot is cleared, and that is one change of topology */
	gen = sotfs_graph_topology_gen();
	sotfs_free_inode(g, id);
	CHK(g->inodes[id - 1].id == 0, "freeing an inode clears its slot");
	CHK(sotfs_graph_topology_gen() == gen + 1, "freeing an inode counts as one change of topology");

	/* an id that names none: nothing moves, in the graph or in front of it */
	id = sotfs_alloc_inode(g, SOTFS_KIND_DIR, 0755);
	CHK(id > 0, "an inode can be allocated again");
	memcpy(&was, g, sizeof(was));
	gen = sotfs_graph_topology_gen();
	for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		unsigned dirty = 0;

		sotfs_free_inode(g, bad[i]);
		for (unsigned k = 0; k < sizeof(box.before); k++)
			dirty += box.before[k] != 0xA5;
		if (dirty) {
			printf("[sotfs-free-inode] FAIL · freeing id %d wrote %u bytes in front of the graph\n", bad[i], dirty);
			fails++;
			memset(box.before, 0xA5, sizeof(box.before));
		}
		CHK(memcmp(&was, g, sizeof(was)) == 0, "freeing an id that names no inode leaves the graph as it was");
		CHK(sotfs_graph_topology_gen() == gen, "freeing an id that names no inode is not a change of topology");
	}
	if (fails)
		return 1;
	printf("[sotfs-free-inode] OK · %u ids that name no inode, nothing touched\n", (unsigned)(sizeof(bad) / sizeof(bad[0])));
	return 0;
}
