/* Independent interoperability fixture. libslirp handles TCP. Restricted IPv4
 * guestfwd delivers bytes to a callback; no host listener or physical
 * interface. */
#include <arpa/inet.h>
#include <assert.h>
#include <slirp/libslirp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static Slirp *stack;
static struct in_addr service;
static uint8_t frames[32][1514], received[8192];
static size_t lengths[32], front, count, used, returned;
static int64_t clock_ns;
static slirp_ssize_t wire(const void *p, size_t n, void *ctx) {
  (void)ctx;
  assert(n <= 1514 && count < 32);
  size_t slot = (front + count++) % 32;
  lengths[slot] = n;
  memcpy(frames[slot], p, n);
  return n;
}
static slirp_ssize_t server(const void *p, size_t n, void *ctx) {
  (void)ctx;
  assert(n <= sizeof(received) - used);
  memcpy(received + used, p, n);
  used += n;
  return n;
}
static int64_t clock_value(void *ctx) {
  (void)ctx;
  return clock_ns;
}
static void noop(void *ctx) { (void)ctx; }
static void notice(const char *msg, void *ctx) {
  (void)msg;
  (void)ctx;
}
static void regfd(slirp_os_socket fd, void *ctx) {
  (void)fd;
  (void)ctx;
}
static void *timer_new(SlirpTimerCb cb, void *data, void *ctx) {
  (void)cb;
  (void)data;
  (void)ctx;
  return NULL; /* IPv6 RA disabled */
}
static void timer_free(void *timer, void *ctx) {
  (void)timer;
  (void)ctx;
}
static void timer_mod(void *timer, int64_t t, void *ctx) {
  (void)timer;
  (void)t;
  (void)ctx;
}
static int addfd(slirp_os_socket fd, int events, void *ctx) {
  (void)fd;
  (void)events;
  (void)ctx;
  return 0;
}
static int ready(int index, void *ctx) {
  (void)index;
  (void)ctx;
  return 0;
}

int fixture_open(void) {
  static const SlirpCb callbacks = {.send_packet = wire,
                                    .guest_error = notice,
                                    .clock_get_ns = clock_value,
                                    .timer_new = timer_new,
                                    .timer_free = timer_free,
                                    .timer_mod = timer_mod,
                                    .notify = noop,
                                    .register_poll_socket = regfd,
                                    .unregister_poll_socket = regfd};
  SlirpConfig c = {.version = 6,
                   .restricted = 1,
                   .in_enabled = true,
                   .disable_host_loopback = true,
                   .disable_dns = true,
                   .disable_dhcp = true};
  inet_pton(AF_INET, "192.0.2.0", &c.vnetwork);
  inet_pton(AF_INET, "255.255.255.248", &c.vnetmask);
  inet_pton(AF_INET, "192.0.2.3", &c.vhost);
  inet_pton(AF_INET, "192.0.2.4", &c.vnameserver);
  inet_pton(AF_INET, "192.0.2.2", &service);
  stack = slirp_new(&c, &callbacks, NULL);
  return stack ? slirp_add_guestfwd(stack, server, NULL, &service, 43100) : -1;
}
void fixture_advance(void) {
  clock_ns += 10000000;
  uint32_t timeout = 0;
  slirp_pollfds_fill_socket(stack, &timeout, addfd, NULL);
  slirp_pollfds_poll(stack, 0, ready, NULL);
  if (used > returned) {
    size_t n = slirp_socket_can_recv(stack, service, 43100);
    if (n > used - returned)
      n = used - returned;
    if (n) {
      uint8_t data[8192];
      for (size_t i = 0; i < n; i++)
        data[i] = (uint8_t)(received[returned + i] ^ 0x9b);
      slirp_socket_recv(stack, service, 43100, data, (int)n);
      returned += n;
    }
  }
}
void fixture_input(const uint8_t *p, size_t n) {
  assert(n <= 1514);
  slirp_input(stack, p, (int)n);
}
size_t fixture_take(uint8_t *out) {
  if (!count)
    return 0;
  size_t n = lengths[front];
  memcpy(out, frames[front], n);
  front = (front + 1) % 32;
  count--;
  return n;
}
size_t fixture_close(void) {
  slirp_cleanup(stack);
  return used;
}
