/* Host reproduction (no Bluetooth) of the fix-round-4 fault of the wired role:
 * BT_UUID_GATT_PRIMARY / BT_UUID_GATT_CHRC are BT_UUID_DECLARE_16() compound
 * literals and, used inside a function, they have automatic storage duration;
 * an attribute that stores the pointer keeps a pointer into the dead frame.
 * Run:  gcc -O2 -o /tmp/lit tools/uuid_literal_lifetime.c && /tmp/lit
 * It prints the literal's address inside reg()'s frame, the value right
 * after the call (16, 0x2800) and the value after a deeper call has used the
 * frame (garbage). Expected of a healthy build: the pointer is in the frame
 * and the value changes.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

struct bt_uuid { uint8_t type; };
struct bt_uuid_16 { struct bt_uuid uuid; uint16_t val; };
#define BT_UUID_INIT_16(v) { .uuid = {16}, .val = (v) }
#define BT_UUID_DECLARE_16(v) ((const struct bt_uuid *)((const struct bt_uuid_16[]){BT_UUID_INIT_16(v)}))
struct attr { const struct bt_uuid *uuid; const char *name; };
static struct attr g[1];
static struct bt_uuid_16 file_scope = BT_UUID_INIT_16(0x2800);

__attribute__((noinline)) static void reg(void)
{
	struct bt_uuid_16 local_anchor; /* reveals the frame address */
	g[0].uuid = BT_UUID_DECLARE_16(0x2800);
	g[0].name = "primary";
	printf("reg: &local_anchor=%p  g[0].uuid=%p  (file_scope=%p)\n",
	       (void *)&local_anchor, (void *)g[0].uuid, (void *)&file_scope);
}

__attribute__((noinline)) static void scribble(void)
{
	volatile uint8_t buf[4096];
	for (size_t i = 0; i < sizeof(buf); i++) buf[i] = 0xA5;
	(void)buf[0];
}

int main(void)
{
	reg();
	printf("before: type=%u val=0x%04x\n", g[0].uuid->type,
	       ((const struct bt_uuid_16 *)g[0].uuid)->val);
	scribble();
	printf("after scribble: type=%u val=0x%04x\n", g[0].uuid->type,
	       ((const struct bt_uuid_16 *)g[0].uuid)->val);
	return 0;
}
