#import <Foundation/Foundation.h>
#import <ApplicationServices/ApplicationServices.h>

// Winit owns the application delegate. Listen for URL events without replacing it.
@interface CraftAnythingOpenURL : NSObject
@property(copy) NSString *pendingURL;
@property(copy) void (^wake)(void);
+ (void)install;
+ (void)wakeWith:(void (^)(void))wake;
+ (NSString *)takeURL;
@end

@implementation CraftAnythingOpenURL
static CraftAnythingOpenURL *listener;

+ (void)install {
    if (listener) return;
    listener = [CraftAnythingOpenURL new];
    [[NSAppleEventManager sharedAppleEventManager]
        setEventHandler:listener
        andSelector:@selector(receive:reply:)
        forEventClass:kInternetEventClass
        andEventID:kAEGetURL];
}

+ (void)wakeWith:(void (^)(void))wake {
    listener.wake = wake;
}

+ (NSString *)takeURL {
    NSString *url = listener.pendingURL;
    listener.pendingURL = nil;
    return url;
}

- (void)receive:(NSAppleEventDescriptor *)event reply:(NSAppleEventDescriptor *)reply {
    (void)reply;
    NSString *url = [[event paramDescriptorForKeyword:keyDirectObject] stringValue];
    if (![url hasPrefix:@"craft-anything:"] || url.length > 256) return;
    self.pendingURL = url;
    if (self.wake) self.wake();
}
@end
