#ifndef SHIM_ZEPHYR_SYS_SLIST_H
#define SHIM_ZEPHYR_SYS_SLIST_H
#include <stddef.h>
#include <stdbool.h>
struct _snode { struct _snode *next; };
typedef struct _snode sys_snode_t;
struct _slist { sys_snode_t *head; sys_snode_t *tail; };
typedef struct _slist sys_slist_t;
static inline void sys_slist_init(sys_slist_t *list) { list->head = NULL; list->tail = NULL; }
static inline bool sys_slist_is_empty(sys_slist_t *list) { return list->head == NULL; }
static inline void sys_slist_append(sys_slist_t *list, sys_snode_t *node)
{
	node->next = NULL;
	if (list->tail == NULL) { list->head = node; list->tail = node; }
	else { list->tail->next = node; list->tail = node; }
}
static inline sys_snode_t *sys_slist_peek_head(sys_slist_t *list) { return list->head; }
#define SYS_SLIST_FOR_EACH_NODE(list, node) 	for ((node) = (list)->head; (node) != NULL; (node) = (node)->next)
#define SYS_SLIST_FOR_EACH_NODE_SAFE(list, node, next) 	for ((node) = (list)->head, (next) = (node) ? (node)->next : NULL; (node) != NULL; 	     (node) = (next), (next) = (node) ? (node)->next : NULL)
#define SYS_SLIST_FOR_EACH_CONTAINER(list, container, member) 	for ((container) = ((list)->head ? (void *)((char *)(list)->head - offsetof(__typeof__(*(container)), member)) : NULL); 	     (container) != NULL; 	     (container) = ((container)->member.next ? (void *)((char *)((container)->member.next - offsetof(__typeof__(*(container)), member)) ) : NULL))
#endif
