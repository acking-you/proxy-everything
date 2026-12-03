// Only the proxy endpoint, protocol switches and PAC discovery switches belong
// to our lease. Merge those keys with the service's current dictionary so a
// concurrent change to bypass domains or another preference survives teardown.
#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <Security/Authorization.h>
#include <errno.h>

static NSDictionary *listenerSettings(uint16_t port) {
    return @{@"HTTPEnable": @1, @"HTTPProxy": @"127.0.0.1", @"HTTPPort": @(port),
             @"HTTPSEnable": @1, @"HTTPSProxy": @"127.0.0.1", @"HTTPSPort": @(port),
             @"SOCKSEnable": @1, @"SOCKSProxy": @"127.0.0.1", @"SOCKSPort": @(port),
             @"ProxyAutoConfigEnable": @0, @"ProxyAutoDiscoveryEnable": @0};
}

int cipherrelay_capture_proxy(const char *serviceName, char **result) {
    @autoreleasepool {
        id prefs = CFBridgingRelease(SCPreferencesCreate(NULL, CFSTR("CipherRelay"), NULL));
        if (!prefs) return SCError();
        id set = CFBridgingRelease(SCNetworkSetCopyCurrent((__bridge SCPreferencesRef)prefs));
        if (!set) return SCError();
        NSArray *services = CFBridgingRelease(SCNetworkSetCopyServices((__bridge SCNetworkSetRef)set));
        for (id item in services) {
            SCNetworkServiceRef service = (__bridge SCNetworkServiceRef)item;
            NSString *name = (__bridge NSString *)SCNetworkServiceGetName(service);
            if (![name isEqualToString:@(serviceName)]) continue;
            id proxy = CFBridgingRelease(SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies));
            if (!proxy) return SCError();
            NSDictionary *config = (__bridge NSDictionary *)SCNetworkProtocolGetConfiguration((__bridge SCNetworkProtocolRef)proxy);
            NSMutableDictionary *saved = [NSMutableDictionary new];
            for (NSString *key in listenerSettings(0)) saved[key] = config[key];
            NSDictionary *snapshot = @{@"service": (__bridge NSString *)SCNetworkServiceGetServiceID(service),
                                       @"values": saved};
            NSData *data = [NSJSONSerialization dataWithJSONObject:snapshot options:0 error:nil];
            if (!data) return EINVAL;
            *result = strdup([[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding].UTF8String);
            return *result ? 0 : ENOMEM;
        }
        return kSCStatusNoKey;
    }
}

// port == 0 replays the captured fields, including keys originally absent.
int cipherrelay_write_proxy(const char *serviceID, const char *settings, uint16_t port) {
    @autoreleasepool {
        NSDictionary *values = port ? listenerSettings(port) : [NSJSONSerialization
            JSONObjectWithData:[@(settings) dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
        if (![values isKindOfClass:[NSDictionary class]]) return EINVAL;
        AuthorizationRef auth = NULL;
        OSStatus status = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, 0, &auth);
        if (status) return (int)status;
        __attribute__((objc_precise_lifetime)) id prefsOwner = CFBridgingRelease(SCPreferencesCreateWithAuthorization(NULL, CFSTR("CipherRelay"), NULL, auth));
        SCPreferencesRef prefs = (__bridge SCPreferencesRef)prefsOwner;
        int result = 0;
        if (!prefs || !SCPreferencesLock(prefs, true)) {
            result = SCError();
        } else {
            id service = CFBridgingRelease(SCNetworkServiceCopy(prefs, (__bridge CFStringRef)@(serviceID)));
            __attribute__((objc_precise_lifetime)) id proxy = service ? CFBridgingRelease(SCNetworkServiceCopyProtocol((__bridge SCNetworkServiceRef)service, kSCNetworkProtocolTypeProxies)) : nil;
            if (!proxy) {
                result = kSCStatusNoKey;
            } else {
                SCNetworkProtocolRef protocol = (__bridge SCNetworkProtocolRef)proxy;
                NSDictionary *current = (__bridge NSDictionary *)SCNetworkProtocolGetConfiguration(protocol);
                NSMutableDictionary *updated = [current mutableCopy] ?: [NSMutableDictionary new];
                for (NSString *key in listenerSettings(port)) updated[key] = values[key];
                if (!SCNetworkProtocolSetConfiguration(protocol, (__bridge CFDictionaryRef)updated)
                    || !SCPreferencesCommitChanges(prefs) || !SCPreferencesApplyChanges(prefs)) result = SCError();
            }
            SCPreferencesUnlock(prefs);
        }
        AuthorizationFree(auth, 0);
        return result;
    }
}
