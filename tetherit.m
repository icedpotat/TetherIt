// TetherIt - userspace Android USB (RNDIS) tethering for macOS, no kext needed.
//
// How it works:
//   1. Finds the phone's RNDIS USB interfaces and drives them from userspace (IOUSBHost).
//   2. Creates a fake-ethernet pair (feth) — feth<N> is the interface macOS uses,
//      feth<N+1> is its peer which we read/write raw frames on via BPF.
//   3. Shuttles Ethernet frames between the phone and the feth pair.
//   4. Runs DHCP on the feth interface and publishes router/DNS to configd.
//
// Must run as root (feth/BPF/network config). Ctrl+C to stop and clean up.

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <IOUSBHost/IOUSBHost.h>
#include <net/bpf.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>

#define IF_UNIT   7000
static char gIfHost[32], gIfPeer[32];
static volatile sig_atomic_t gStop = 0;
static int gBpf = -1;
static IOUSBHostInterface *gCtrl, *gData;
static IOUSBHostPipe *gIn, *gOut;
static NSUInteger gOutMPS = 512;
static uint32_t gReqId = 1;
static NSString *const kSvc = @"State:/Network/Service/TetherIt";

static void logf_(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    fprintf(stderr, "[tetherit] %s\n", s.UTF8String);
}

static NSString *sh(NSString *cmd) {
    NSTask *t = [NSTask new];
    t.launchPath = @"/bin/sh";
    t.arguments = @[@"-c", cmd];
    NSPipe *p = [NSPipe pipe];
    t.standardOutput = p; t.standardError = [NSFileHandle fileHandleWithNullDevice];
    [t launch];
    NSData *d = [p.fileHandleForReading readDataToEndOfFile];
    [t waitUntilExit];
    return [[[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

static void scutil(NSString *script) {
    NSTask *t = [NSTask new];
    t.launchPath = @"/usr/sbin/scutil";
    NSPipe *p = [NSPipe pipe];
    t.standardInput = p;
    [t launch];
    [p.fileHandleForWriting writeData:[script dataUsingEncoding:NSUTF8StringEncoding]];
    [p.fileHandleForWriting closeFile];
    [t waitUntilExit];
}

// ---------------------------------------------------------------- USB discovery

static int intProp(io_service_t s, CFStringRef key) {
    CFTypeRef v = IORegistryEntryCreateCFProperty(s, key, kCFAllocatorDefault, 0);
    int r = -1;
    if (v && CFGetTypeID(v) == CFNumberGetTypeID()) CFNumberGetValue(v, kCFNumberIntType, &r);
    if (v) CFRelease(v);
    return r;
}

static BOOL isRndisCtrl(int c, int s, int p) {
    return (c == 0xE0 && s == 0x01 && p == 0x03) ||   // Wireless controller / RNDIS
           (c == 0xEF && s == 0x04 && p == 0x01) ||   // Misc / RNDIS
           (c == 0x02 && s == 0x02 && p == 0xFF);     // CDC ACM vendor (Linux gadget RNDIS)
}

// Returns YES and fills ctrl/data services if an RNDIS function is attached.
static BOOL findRndis(io_service_t *ctrlOut, io_service_t *dataOut) {
    io_iterator_t it;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOUSBHostInterface"), &it) != KERN_SUCCESS)
        return NO;
    io_service_t s; BOOL found = NO;
    while (!found && (s = IOIteratorNext(it))) {
        if (isRndisCtrl(intProp(s, CFSTR("bInterfaceClass")), intProp(s, CFSTR("bInterfaceSubClass")),
                        intProp(s, CFSTR("bInterfaceProtocol")))) {
            int ctrlNum = intProp(s, CFSTR("bInterfaceNumber"));
            io_registry_entry_t dev;
            if (IORegistryEntryGetParentEntry(s, kIOServicePlane, &dev) == KERN_SUCCESS) {
                io_iterator_t ci;
                if (IORegistryEntryGetChildIterator(dev, kIOServicePlane, &ci) == KERN_SUCCESS) {
                    io_service_t c; io_service_t best = 0; int bestNum = 1 << 30;
                    while ((c = IOIteratorNext(ci))) {
                        int n = intProp(c, CFSTR("bInterfaceNumber"));
                        if (intProp(c, CFSTR("bInterfaceClass")) == 0x0A && n > ctrlNum && n < bestNum) {
                            if (best) IOObjectRelease(best);
                            best = c; bestNum = n;
                        } else IOObjectRelease(c);
                    }
                    IOObjectRelease(ci);
                    if (best) { *ctrlOut = s; *dataOut = best; found = YES; }
                }
                IOObjectRelease(dev);
            }
        }
        if (!found) IOObjectRelease(s);
    }
    IOObjectRelease(it);
    return found;
}

// ---------------------------------------------------------------- RNDIS

static BOOL rndisCommand(NSMutableData *msg, uint32_t expectType, NSMutableData **reply) {
    NSError *err = nil;
    IOUSBDeviceRequest req = {
        .bmRequestType = 0x21, .bRequest = 0x00, .wValue = 0,
        .wIndex = (uint16_t)gCtrl.interfaceDescriptor->bInterfaceNumber, .wLength = (uint16_t)msg.length };
    NSUInteger n = 0;
    if (![gCtrl sendDeviceRequest:req data:msg bytesTransferred:&n completionTimeout:5 error:&err]) {
        logf_(@"SEND_ENCAPSULATED_COMMAND failed: %@", err); return NO;
    }
    uint32_t sentId = ((uint32_t *)msg.mutableBytes)[2];
    for (int tries = 0; tries < 50; tries++) {
        NSMutableData *buf = [NSMutableData dataWithLength:4096];
        IOUSBDeviceRequest r2 = {
            .bmRequestType = 0xA1, .bRequest = 0x01, .wValue = 0,
            .wIndex = req.wIndex, .wLength = 4096 };
        n = 0; err = nil;
        if ([gCtrl sendDeviceRequest:r2 data:buf bytesTransferred:&n completionTimeout:5 error:&err] && n >= 12) {
            uint32_t *w = buf.mutableBytes;
            if (w[0] == expectType && w[2] == sentId) {
                buf.length = n;
                if (n >= 16 && w[3] != 0) { logf_(@"RNDIS status 0x%08x for msg 0x%08x", w[3], expectType); return NO; }
                if (reply) *reply = buf;
                return YES;
            }
            // else: keepalive / indicate status, ignore
        }
        usleep(20000);
    }
    logf_(@"no RNDIS reply for 0x%08x", expectType);
    return NO;
}

static NSMutableData *mkMsg(uint32_t type, uint32_t len) {
    NSMutableData *d = [NSMutableData dataWithLength:len];
    uint32_t *w = d.mutableBytes;
    w[0] = type; w[1] = len; w[2] = gReqId++;
    return d;
}

static BOOL rndisInit(void) {
    NSMutableData *m = mkMsg(0x00000002, 24);       // REMOTE_NDIS_INITIALIZE_MSG
    uint32_t *w = m.mutableBytes;
    w[3] = 1; w[4] = 0; w[5] = 0x4000;
    if (!rndisCommand(m, 0x80000002, NULL)) return NO;

    m = mkMsg(0x00000005, 28 + 4);                  // REMOTE_NDIS_SET_MSG
    w = m.mutableBytes;
    w[3] = 0x0001010E;                              // OID_GEN_CURRENT_PACKET_FILTER
    w[4] = 4; w[5] = 20; w[6] = 0;
    w[7] = 0x01 | 0x02 | 0x04 | 0x08;               // directed|multicast|all-multicast|broadcast
    return rndisCommand(m, 0x80000005, NULL);
}

// ---------------------------------------------------------------- BPF / feth

static int openBpf(const char *ifname) {
    int fd = -1;
    for (int i = 0; i < 256 && fd < 0; i++) {
        char p[32]; snprintf(p, sizeof p, "/dev/bpf%d", i);
        fd = open(p, O_RDWR);
    }
    if (fd < 0) return -1;
    u_int blen = 65536; ioctl(fd, BIOCSBLEN, &blen);
    struct ifreq ifr = {0};
    strlcpy(ifr.ifr_name, ifname, sizeof ifr.ifr_name);
    if (ioctl(fd, BIOCSETIF, &ifr) < 0) { close(fd); return -1; }
    u_int one = 1, zero = 0;
    ioctl(fd, BIOCIMMEDIATE, &one);
    ioctl(fd, BIOCSHDRCMPLT, &one);
    ioctl(fd, BIOCSSEESENT, &zero);
    ioctl(fd, BIOCPROMISC, NULL);
    return fd;
}

static void tearDownNet(void) {
    scutil([NSString stringWithFormat:@"remove %@/IPv4\nremove %@/DNS\n", kSvc, kSvc]);
    sh([NSString stringWithFormat:@"ipconfig set %s NONE; ifconfig %s destroy; ifconfig %s destroy",
        gIfHost, gIfHost, gIfPeer]);
}

static BOOL setUpFeth(void) {
    tearDownNet();
    NSString *r = sh([NSString stringWithFormat:
        @"ifconfig %s create && ifconfig %s create && ifconfig %s peer %s && "
        @"ifconfig %s mtu 1500 up && ifconfig %s mtu 1500 up && echo ok",
        gIfHost, gIfPeer, gIfPeer, gIfHost, gIfPeer, gIfHost]);
    return [r hasSuffix:@"ok"];
}

// ---------------------------------------------------------------- pumps

// phone -> mac
static void *usbToBpf(void *arg) {
    NSMutableData *buf = [NSMutableData dataWithLength:32768];
    while (!gStop) {
        @autoreleasepool {
            NSUInteger n = 0; NSError *err = nil;
            buf.length = 32768;
            if (![gIn sendIORequestWithData:buf bytesTransferred:&n completionTimeout:0 error:&err]) {
                if (gStop) break;
                logf_(@"USB read error: %@", err.localizedDescription);
                gStop = 2; break;
            }
            uint8_t *p = buf.mutableBytes;
            NSUInteger off = 0;
            while (off + 44 <= n) {
                uint32_t *w = (uint32_t *)(p + off);
                uint32_t type = w[0], len = w[1];
                if (len < 44 || off + len > n) break;
                if (type == 1) {
                    uint32_t dOff = w[2] + 8, dLen = w[3];
                    if (dOff + dLen <= len) write(gBpf, p + off + dOff, dLen);
                }
                off += len;
            }
        }
    }
    return NULL;
}

// mac -> phone
static void *bpfToUsb(void *arg) {
    u_int blen = 0; ioctl(gBpf, BIOCGBLEN, &blen);
    uint8_t *rbuf = malloc(blen);
    NSMutableData *out = [NSMutableData dataWithLength:2048];
    while (!gStop) {
        ssize_t n = read(gBpf, rbuf, blen);
        if (n <= 0) { if (gStop) break; continue; }
        uint8_t *p = rbuf;
        while (p < rbuf + n) {
            struct bpf_hdr *h = (struct bpf_hdr *)p;
            uint32_t cap = h->bh_caplen;
            if (cap > 0 && cap <= 1600) @autoreleasepool {
                uint32_t total = 44 + cap;
                if (total % gOutMPS == 0) total++;   // avoid needing a zero-length packet
                out.length = total;
                memset(out.mutableBytes, 0, 44);
                uint32_t *w = out.mutableBytes;
                w[0] = 1; w[1] = total; w[2] = 36; w[3] = cap;
                memcpy((uint8_t *)out.mutableBytes + 44, p + h->bh_hdrlen, cap);
                if (total > 44 + cap) ((uint8_t *)out.mutableBytes)[total - 1] = 0;
                NSUInteger done = 0; NSError *err = nil;
                if (![gOut sendIORequestWithData:out bytesTransferred:&done completionTimeout:5 error:&err] && !gStop)
                    logf_(@"USB write error: %@", err.localizedDescription);
            }
            p += BPF_WORDALIGN(h->bh_hdrlen + h->bh_caplen);
        }
    }
    free(rbuf);
    return NULL;
}

// ---------------------------------------------------------------- endpoints

static BOOL openEndpoints(void) {
    const IOUSBConfigurationDescriptor *cfg = gData.configurationDescriptor;
    uint8_t want = gData.interfaceDescriptor->bInterfaceNumber;
    const uint8_t *p = (const uint8_t *)cfg, *end = p + cfg->wTotalLength;
    BOOL inIface = NO; NSError *err = nil;
    while (p + 2 <= end && p[0] >= 2) {
        if (p[1] == 4) inIface = (p[2] == want && p[3] == 0);
        else if (p[1] == 5 && inIface && (p[3] & 3) == 2) {
            uint8_t addr = p[2];
            IOUSBHostPipe *pipe = [gData copyPipeWithAddress:addr error:&err];
            if (!pipe) { logf_(@"copyPipe 0x%02x: %@", addr, err); return NO; }
            if (addr & 0x80) gIn = pipe;
            else { gOut = pipe; gOutMPS = (p[4] | (p[5] << 8)) & 0x7FF; if (!gOutMPS) gOutMPS = 512; }
        }
        p += p[0];
    }
    return gIn && gOut;
}

// ---------------------------------------------------------------- network config

static BOOL configureIP(void) {
    sh([NSString stringWithFormat:@"ipconfig set %s DHCP", gIfHost]);
    NSString *ip = @"";
    for (int i = 0; i < 60 && !gStop && ip.length == 0; i++) {
        usleep(500000);
        ip = sh([NSString stringWithFormat:@"ipconfig getifaddr %s", gIfHost]);
    }
    if (ip.length == 0) { logf_(@"DHCP failed — is USB tethering enabled on the phone?"); return NO; }
    NSString *mask = sh([NSString stringWithFormat:@"ipconfig getoption %s subnet_mask", gIfHost]);
    NSString *router = sh([NSString stringWithFormat:@"ipconfig getoption %s router", gIfHost]);
    NSString *pkt = sh([NSString stringWithFormat:@"ipconfig getpacket %s | grep domain_name_server", gIfHost]);
    NSMutableArray *dns = [NSMutableArray array];
    NSRange a = [pkt rangeOfString:@"{"], b = [pkt rangeOfString:@"}"];
    if (a.location != NSNotFound && b.location != NSNotFound && b.location > a.location)
        for (NSString *x in [[pkt substringWithRange:NSMakeRange(a.location + 1, b.location - a.location - 1)]
                             componentsSeparatedByString:@","]) {
            NSString *t = [x stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            if (t.length) [dns addObject:t];
        }
    if (!dns.count && router.length) [dns addObject:router];
    logf_(@"IP %@ mask %@ router %@ dns %@", ip, mask, router, [dns componentsJoinedByString:@" "]);

    scutil([NSString stringWithFormat:
        @"d.init\nd.add Addresses * %@\nd.add SubnetMasks * %@\nd.add Router %@\n"
        @"d.add InterfaceName %s\nd.add OverridePrimary # 1\nset %@/IPv4\n"
        @"d.init\nd.add ServerAddresses * %@\nd.add SupplementalMatchDomains * \"\"\nset %@/DNS\n",
        ip, mask.length ? mask : @"255.255.255.0", router, gIfHost, kSvc,
        [dns componentsJoinedByString:@" "], kSvc]);
    // Make sure the default route goes via the phone even if configd is slow.
    if (router.length)
        sh([NSString stringWithFormat:@"route -n change default %@ -ifscope %s >/dev/null 2>&1; "
            @"route -n delete default >/dev/null 2>&1; route -n add default %@", router, gIfHost, router]);
    return YES;
}

// ---------------------------------------------------------------- main

static void onSig(int s) { gStop = 1; }

static int runSession(void) {
    io_service_t cs = 0, ds = 0;
    logf_(@"waiting for an Android phone with USB tethering enabled...");
    while (!gStop && !findRndis(&cs, &ds)) sleep(2);
    if (gStop) return 0;

    NSError *err = nil;
    dispatch_queue_t q = dispatch_queue_create("tetherit.usb", DISPATCH_QUEUE_SERIAL);
    gCtrl = [[IOUSBHostInterface alloc] initWithIOService:cs options:IOUSBHostObjectInitOptionsNone
                                                    queue:q error:&err interestHandler:nil];
    if (gCtrl) gData = [[IOUSBHostInterface alloc] initWithIOService:ds options:IOUSBHostObjectInitOptionsNone
                                                               queue:q error:&err interestHandler:nil];
    IOObjectRelease(cs); IOObjectRelease(ds);
    if (!gCtrl || !gData) { logf_(@"cannot open USB interfaces: %@", err); sleep(3); return 1; }
    logf_(@"found RNDIS device, initializing");

    if (!rndisInit() || !openEndpoints()) {
        logf_(@"RNDIS init failed"); [gCtrl destroy]; [gData destroy]; gCtrl = gData = nil; sleep(3); return 1;
    }
    if (!setUpFeth() || (gBpf = openBpf(gIfPeer)) < 0) {
        logf_(@"failed to create %s/%s", gIfHost, gIfPeer); return 2;
    }

    pthread_t t1, t2;
    pthread_create(&t1, NULL, usbToBpf, NULL);
    pthread_create(&t2, NULL, bpfToUsb, NULL);
    if (configureIP()) logf_(@"tethering up on %s — Ctrl+C to stop", gIfHost);

    while (!gStop) sleep(1);
    BOOL unplugged = (gStop == 2);

    gStop = 1;
    [gIn abortWithError:nil]; [gOut abortWithError:nil];
    close(gBpf); gBpf = -1;
    pthread_cancel(t2);
    pthread_join(t1, NULL); pthread_join(t2, NULL);
    [gCtrl destroy]; [gData destroy];
    gCtrl = gData = nil; gIn = gOut = nil;
    tearDownNet();
    if (unplugged) { logf_(@"phone disconnected"); gStop = 0; return 1; }
    return 0;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (geteuid() != 0) { fprintf(stderr, "tetherit must run as root: sudo %s\n", argv[0]); return 1; }
        snprintf(gIfHost, sizeof gIfHost, "feth%d", IF_UNIT);
        snprintf(gIfPeer, sizeof gIfPeer, "feth%d", IF_UNIT + 1);
        signal(SIGINT, onSig); signal(SIGTERM, onSig); signal(SIGHUP, onSig);
        int rc;
        do { rc = runSession(); } while (rc == 1 && !gStop);   // reconnect on replug
        logf_(@"stopped");
        return rc == 2 ? 1 : 0;
    }
}
