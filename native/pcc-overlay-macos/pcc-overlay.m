// Zero-focus, 100% click-through macOS transparent HUD overlay daemon for Private Desktop MCP
// Backed by Cocoa + QuartzCore (Metal-accelerated on Apple Silicon & OPD2404 NativeAdrenoMetal).
// Compile natively: clang -fobjc-arc -O2 -framework Cocoa -framework QuartzCore pcc-overlay.m -o pcc-overlay-macos

#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>

static NSString *const kPccOverlayVersion = @"1.7.0";

static NSColor *colorFromHex(NSString *hex) {
    if (![hex isKindOfClass:[NSString class]] || hex.length == 0) {
        return [NSColor colorWithSRGBRed:0.0 green:0.898 blue:1.0 alpha:1.0];
    }
    NSString *s = [hex stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([s hasPrefix:@"#"]) s = [s substringFromIndex:1];
    if (s.length == 6) {
        unsigned int rgb = 0;
        if ([[NSScanner scannerWithString:s] scanHexInt:&rgb]) {
            return [NSColor colorWithSRGBRed:((rgb >> 16) & 0xFF) / 255.0
                                       green:((rgb >> 8) & 0xFF) / 255.0
                                        blue:(rgb & 0xFF) / 255.0
                                       alpha:1.0];
        }
    }
    return [NSColor colorWithSRGBRed:0.0 green:0.898 blue:1.0 alpha:1.0];
}

@interface PccOverlayView : NSView
@property (nonatomic, strong) NSArray<NSDictionary *> *items;
@end

@implementation PccOverlayView

- (BOOL)isFlipped { return YES; }

- (void)drawPillLabel:(NSString *)text atX:(CGFloat)x y:(CGFloat)y color:(NSColor *)color fontSize:(CGFloat)fontSize {
    if (![text isKindOfClass:[NSString class]] || text.length == 0) return;
    NSDictionary *attrs = @{
        NSFontAttributeName: [NSFont boldSystemFontOfSize:fontSize],
        NSForegroundColorAttributeName: [NSColor colorWithSRGBRed:0.98 green:0.99 blue:1.0 alpha:1.0]
    };
    NSSize sz = [text sizeWithAttributes:attrs];
    CGFloat padX = 10.0, padY = 5.0;
    CGFloat pw = sz.width + padX * 2.0;
    CGFloat ph = sz.height + padY * 2.0;
    CGFloat bx = MAX(8.0, x);
    CGFloat by = MAX(8.0, y - ph - 6.0);
    NSRect pill = NSMakeRect(bx, by, pw, ph);
    NSBezierPath *path = [NSBezierPath bezierPathWithRoundedRect:pill xRadius:7.0 yRadius:7.0];
    [[NSColor colorWithSRGBRed:0.06 green:0.08 blue:0.12 alpha:0.90] setFill];
    [path fill];
    [[color colorWithAlphaComponent:0.95] setStroke];
    path.lineWidth = 1.5;
    [path stroke];
    [text drawAtPoint:NSMakePoint(bx + padX, by + padY) withAttributes:attrs];
}

- (void)drawRect:(NSRect)dirtyRect {
    [[NSColor clearColor] setFill];
    NSRectFill(dirtyRect);
    if (self.items.count == 0) return;

    CGFloat sw = self.bounds.size.width;
    CGFloat sh = self.bounds.size.height;

    for (NSDictionary *it in self.items) {
        if (![it isKindOfClass:[NSDictionary class]]) continue;
        NSString *kind = [it[@"type"] isKindOfClass:[NSString class]] ? it[@"type"] : @"box";
        BOOL norm = [it[@"normalized"] boolValue];
        NSColor *color = colorFromHex(it[@"color"]);
        CGFloat stroke = it[@"strokeWidth"] ? [it[@"strokeWidth"] doubleValue] : (it[@"stroke_width"] ? [it[@"stroke_width"] doubleValue] : 3.0);
        stroke = MAX(1.0, MIN(20.0, stroke));
        CGFloat fillAlpha = it[@"fillOpacity"] ? [it[@"fillOpacity"] doubleValue] : (it[@"fill_opacity"] ? [it[@"fill_opacity"] doubleValue] : 0.14);
        fillAlpha = MAX(0.0, MIN(0.85, fillAlpha));
        NSString *label = [it[@"label"] isKindOfClass:[NSString class]] ? it[@"label"] : @"";

        if ([kind isEqualToString:@"box"] || [kind isEqualToString:@"rect"]) {
            CGFloat x = [it[@"x"] doubleValue];
            CGFloat y = [it[@"y"] doubleValue];
            CGFloat w = it[@"width"] ? [it[@"width"] doubleValue] : [it[@"w"] doubleValue];
            CGFloat h = it[@"height"] ? [it[@"height"] doubleValue] : [it[@"h"] doubleValue];
            if (norm) { x *= sw; y *= sh; w *= sw; h *= sh; }
            NSBezierPath *p = [NSBezierPath bezierPathWithRoundedRect:NSMakeRect(x, y, w, h) xRadius:8.0 yRadius:8.0];
            if (fillAlpha > 0.0) {
                [[color colorWithAlphaComponent:fillAlpha] setFill];
                [p fill];
            }
            [[color colorWithAlphaComponent:0.96] setStroke];
            p.lineWidth = stroke;
            [p stroke];
            [self drawPillLabel:label atX:x y:y color:color fontSize:14.0];
        } else if ([kind isEqualToString:@"circle"] || [kind isEqualToString:@"ring"]) {
            CGFloat cx = [it[@"x"] doubleValue];
            CGFloat cy = [it[@"y"] doubleValue];
            CGFloat r = it[@"radius"] ? [it[@"radius"] doubleValue] : [it[@"r"] doubleValue];
            if (norm) { cx *= sw; cy *= sh; r *= MIN(sw, sh); }
            NSBezierPath *p = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - r, cy - r, r * 2.0, r * 2.0)];
            if (fillAlpha > 0.0) {
                [[color colorWithAlphaComponent:fillAlpha] setFill];
                [p fill];
            }
            [[color colorWithAlphaComponent:0.96] setStroke];
            p.lineWidth = stroke;
            [p stroke];
            [self drawPillLabel:label atX:(cx - r) y:(cy - r) color:color fontSize:14.0];
        } else if ([kind isEqualToString:@"arrow"] || [kind isEqualToString:@"line"]) {
            CGFloat x1 = [it[@"x1"] doubleValue], y1 = [it[@"y1"] doubleValue];
            CGFloat x2 = [it[@"x2"] doubleValue], y2 = [it[@"y2"] doubleValue];
            if (norm) { x1 *= sw; y1 *= sh; x2 *= sw; y2 *= sh; }
            double angle = atan2(y2 - y1, x2 - x1);
            double head = MAX(14.0, stroke * 4.5);
            double wing = 0.45;
            NSBezierPath *p = [NSBezierPath bezierPath];
            p.lineCapStyle = NSLineCapStyleRound;
            p.lineJoinStyle = NSLineJoinStyleRound;
            [p moveToPoint:NSMakePoint(x1, y1)];
            [p lineToPoint:NSMakePoint(x2, y2)];
            [p moveToPoint:NSMakePoint(x2 - head * cos(angle - wing), y2 - head * sin(angle - wing))];
            [p lineToPoint:NSMakePoint(x2, y2)];
            [p lineToPoint:NSMakePoint(x2 - head * cos(angle + wing), y2 - head * sin(angle + wing))];
            [[color colorWithAlphaComponent:0.98] setStroke];
            p.lineWidth = stroke;
            [p stroke];
            [self drawPillLabel:label atX:x1 y:y1 color:color fontSize:14.0];
        } else if ([kind isEqualToString:@"caption"] || [kind isEqualToString:@"subtitle"] || [kind isEqualToString:@"toast"]) {
            NSString *text = [it[@"text"] isKindOfClass:[NSString class]] ? it[@"text"] : label;
            if (text.length == 0) continue;
            NSString *pos = [it[@"position"] isKindOfClass:[NSString class]] ? it[@"position"] : @"top";
            NSDictionary *attrs = @{
                NSFontAttributeName: [NSFont boldSystemFontOfSize:17.0],
                NSForegroundColorAttributeName: [NSColor colorWithSRGBRed:0.98 green:0.99 blue:1.0 alpha:1.0]
            };
            NSSize sz = [text sizeWithAttributes:attrs];
            CGFloat padX = 18.0, padY = 10.0;
            CGFloat pw = sz.width + padX * 2.0, ph = sz.height + padY * 2.0;
            CGFloat bx = (sw - pw) / 2.0, by = 36.0;
            if ([pos isEqualToString:@"bottom"]) { by = sh - ph - 52.0; }
            else if ([pos isEqualToString:@"top-left"]) { bx = 24.0; by = 36.0; }
            else if ([pos isEqualToString:@"top-right"]) { bx = sw - pw - 24.0; by = 36.0; }
            else if ([pos isEqualToString:@"bottom-left"]) { bx = 24.0; by = sh - ph - 52.0; }
            else if ([pos isEqualToString:@"bottom-right"]) { bx = sw - pw - 24.0; by = sh - ph - 52.0; }
            NSBezierPath *pill = [NSBezierPath bezierPathWithRoundedRect:NSMakeRect(bx, by, pw, ph) xRadius:12.0 yRadius:12.0];
            [[NSColor colorWithSRGBRed:0.06 green:0.08 blue:0.12 alpha:0.92] setFill];
            [pill fill];
            [[color colorWithAlphaComponent:0.95] setStroke];
            pill.lineWidth = 2.0;
            [pill stroke];
            [text drawAtPoint:NSMakePoint(bx + padX, by + padY) withAttributes:attrs];
        }
    }
}
@end

static NSString *socketPath(void) {
    return [NSString stringWithFormat:@"/tmp/pcc-overlay-%u.sock", (unsigned int)getuid()];
}

static NSString *sendIpc(NSString *payload) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return nil;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, socketPath().UTF8String, sizeof(addr.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return nil;
    }
    NSString *line = [payload hasSuffix:@"\n"] ? payload : [payload stringByAppendingString:@"\n"];
    const char *buf = line.UTF8String;
    ssize_t left = (ssize_t)strlen(buf);
    while (left > 0) {
        ssize_t n = write(fd, buf, (size_t)left);
        if (n <= 0) break;
        buf += n; left -= n;
    }
    NSMutableData *resp = [NSMutableData data];
    char rbuf[4096];
    ssize_t n;
    while ((n = read(fd, rbuf, sizeof(rbuf))) > 0) {
        [resp appendBytes:rbuf length:(NSUInteger)n];
        if (memchr(rbuf, '\n', (size_t)n)) break;
    }
    close(fd);
    return [[[NSString alloc] initWithData:resp encoding:NSUTF8StringEncoding] stringByTrimmingCharactersInSet:[NSCharacterSet newlineCharacterSet]];
}

@interface PccOverlayDaemon : NSObject
@property (nonatomic, strong) NSWindow *window;
@property (nonatomic, strong) PccOverlayView *view;
@property (nonatomic, strong) NSMutableArray<NSDictionary *> *activeItems;
@property (nonatomic, strong) NSTimer *clearTimer;
@property (nonatomic, assign) NSTimeInterval expiresAt;
@property (nonatomic, strong) dispatch_source_t acceptSource;
@property (nonatomic, assign) int listenFd;
@end

@implementation PccOverlayDaemon

- (void)setupWindow {
    NSScreen *screen = [NSScreen mainScreen];
    NSRect frame = screen ? screen.frame : NSMakeRect(0, 0, 1500, 1060);
    self.window = [[NSWindow alloc] initWithContentRect:frame
                                              styleMask:NSWindowStyleMaskBorderless
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.level = NSScreenSaverWindowLevel;
    self.window.opaque = NO;
    self.window.hasShadow = NO;
    self.window.backgroundColor = [NSColor clearColor];
    self.window.ignoresMouseEvents = YES;
    self.window.collectionBehavior = NSWindowCollectionBehaviorCanJoinAllSpaces |
                                     NSWindowCollectionBehaviorFullScreenAuxiliary |
                                     NSWindowCollectionBehaviorIgnoresCycle;
    self.view = [[PccOverlayView alloc] initWithFrame:NSMakeRect(0, 0, frame.size.width, frame.size.height)];
    self.view.wantsLayer = YES;
    self.window.contentView = self.view;
    self.activeItems = [NSMutableArray array];
}

- (void)refreshUI {
    NSScreen *screen = [NSScreen mainScreen];
    if (screen && !NSEqualRects(self.window.frame, screen.frame)) {
        [self.window setFrame:screen.frame display:NO];
        self.view.frame = NSMakeRect(0, 0, screen.frame.size.width, screen.frame.size.height);
    }
    self.view.items = [self.activeItems copy];
    if (self.activeItems.count == 0) {
        [self.window orderOut:nil];
    } else {
        [self.window orderFrontRegardless];
        [self.view setNeedsDisplay:YES];
    }
}

- (NSString *)handleJsonLine:(NSString *)line {
    NSError *err = nil;
    id obj = [NSJSONSerialization JSONObjectWithData:[line dataUsingEncoding:NSUTF8StringEncoding] options:0 error:&err];
    if (![obj isKindOfClass:[NSDictionary class]]) {
        return @"{\"ok\":false,\"error\":\"Invalid JSON\"}";
    }
    NSDictionary *cmd = (NSDictionary *)obj;
    NSString *action = [cmd[@"action"] isKindOfClass:[NSString class]] ? cmd[@"action"] : @"show";
    CGFloat sw = self.window.frame.size.width, sh = self.window.frame.size.height;

    if ([action isEqualToString:@"clear"]) {
        [self.clearTimer invalidate]; self.clearTimer = nil;
        self.expiresAt = 0;
        [self.activeItems removeAllObjects];
        [self refreshUI];
        return [NSString stringWithFormat:@"{\"ok\":true,\"action\":\"clear\",\"activeCount\":0,\"screen\":[%.0f,%.0f],\"backend\":\"macos-metal\"}", sw, sh];
    }
    if ([action isEqualToString:@"status"]) {
        long rem = self.expiresAt > 0 ? (long)MAX(0.0, (self.expiresAt - [NSDate date].timeIntervalSince1970) * 1000.0) : 0;
        return [NSString stringWithFormat:@"{\"ok\":true,\"action\":\"status\",\"version\":\"%@\",\"pid\":%d,\"activeCount\":%lu,\"remainingMs\":%ld,\"screen\":[%.0f,%.0f],\"backend\":\"macos-metal\"}",
                kPccOverlayVersion, getpid(), (unsigned long)self.activeItems.count, rem, sw, sh];
    }
    if ([action isEqualToString:@"quit"] || [action isEqualToString:@"stop"]) {
        unlink(socketPath().UTF8String);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(50 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
            [NSApp terminate:nil];
        });
        return @"{\"ok\":true,\"action\":\"quit\"}";
    }

    BOOL clearExisting = cmd[@"clear_existing"] ? [cmd[@"clear_existing"] boolValue] : (cmd[@"clearExisting"] ? [cmd[@"clearExisting"] boolValue] : YES);
    if (clearExisting) [self.activeItems removeAllObjects];
    if ([cmd[@"items"] isKindOfClass:[NSArray class]]) {
        [self.activeItems addObjectsFromArray:cmd[@"items"]];
    }
    double durMs = cmd[@"duration_ms"] ? [cmd[@"duration_ms"] doubleValue] : (cmd[@"durationMs"] ? [cmd[@"durationMs"] doubleValue] : 8000.0);
    [self.clearTimer invalidate]; self.clearTimer = nil;
    if (durMs > 0) {
        self.expiresAt = [NSDate date].timeIntervalSince1970 + durMs / 1000.0;
        __weak typeof(self) weakSelf = self;
        self.clearTimer = [NSTimer scheduledTimerWithTimeInterval:(durMs / 1000.0) repeats:NO block:^(NSTimer * _Nonnull t) {
            [weakSelf.activeItems removeAllObjects];
            weakSelf.expiresAt = 0;
            [weakSelf refreshUI];
        }];
    } else {
        self.expiresAt = 0;
    }
    [self refreshUI];
    return [NSString stringWithFormat:@"{\"ok\":true,\"action\":\"show\",\"activeCount\":%lu,\"durationMs\":%.0f,\"screen\":[%.0f,%.0f],\"backend\":\"macos-metal\"}",
            (unsigned long)self.activeItems.count, durMs, sw, sh];
}

- (BOOL)startServer {
    NSString *sp = socketPath();
    unlink(sp.UTF8String);
    self.listenFd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (self.listenFd < 0) return NO;
    fcntl(self.listenFd, F_SETFL, O_NONBLOCK);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sp.UTF8String, sizeof(addr.sun_path) - 1);
    if (bind(self.listenFd, (struct sockaddr *)&addr, sizeof(addr)) != 0) return NO;
    chmod(sp.UTF8String, 0600);
    if (listen(self.listenFd, 16) != 0) return NO;

    self.acceptSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)self.listenFd, 0, dispatch_get_main_queue());
    __weak typeof(self) weakSelf = self;
    dispatch_source_set_event_handler(self.acceptSource, ^{
        int cfd;
        while ((cfd = accept(weakSelf.listenFd, NULL, NULL)) >= 0) {
            char buf[65536];
            ssize_t n = read(cfd, buf, sizeof(buf) - 1);
            if (n > 0) {
                buf[n] = '\0';
                NSString *line = [[NSString stringWithUTF8String:buf] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
                NSString *resp = [[weakSelf handleJsonLine:line] stringByAppendingString:@"\n"];
                const char *rb = resp.UTF8String;
                (void)write(cfd, rb, strlen(rb));
            }
            close(cfd);
        }
    });
    dispatch_resume(self.acceptSource);
    return YES;
}
@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            fprintf(stderr, "Usage: pcc-overlay-macos [--version | --daemon | --show <json> | --clear | --status]\n");
            return 1;
        }
        NSString *cmd = [NSString stringWithUTF8String:argv[1]];
        if ([cmd isEqualToString:@"--version"]) {
            printf("{\"ok\":true,\"name\":\"pcc-overlay-macos\",\"version\":\"%s\",\"backend\":\"macos-metal\"}\n", kPccOverlayVersion.UTF8String);
            return 0;
        }
        if ([cmd isEqualToString:@"--clear"]) {
            NSString *r = sendIpc(@"{\"action\":\"clear\"}");
            if (!r) { fprintf(stderr, "{\"ok\":false,\"error\":\"daemon not running\"}\n"); return 1; }
            printf("%s\n", r.UTF8String); return 0;
        }
        if ([cmd isEqualToString:@"--status"]) {
            NSString *r = sendIpc(@"{\"action\":\"status\"}");
            if (!r) { fprintf(stderr, "{\"ok\":false,\"error\":\"daemon not running\"}\n"); return 1; }
            printf("%s\n", r.UTF8String); return 0;
        }
        if ([cmd isEqualToString:@"--show"]) {
            NSString *payload = argc >= 3 ? [NSString stringWithUTF8String:argv[2]] : @"{}";
            NSString *r = sendIpc(payload);
            if (!r) { fprintf(stderr, "{\"ok\":false,\"error\":\"daemon not running\"}\n"); return 1; }
            printf("%s\n", r.UTF8String); return 0;
        }
        if ([cmd isEqualToString:@"--daemon"]) {
            NSApplication *app = [NSApplication sharedApplication];
            [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
            PccOverlayDaemon *daemon = [[PccOverlayDaemon alloc] init];
            [daemon setupWindow];
            if (![daemon startServer]) {
                fprintf(stderr, "{\"ok\":false,\"error\":\"Failed to bind overlay socket\"}\n");
                return 1;
            }
            [app run];
            return 0;
        }
        return 1;
    }
}
