// Unprivileged read-only queries against SystemConfiguration preferences.
//
// Never call `SCPreferencesCreateWithAuthorization` or `AuthorizationCreate`
// from the app process: third-party binaries lack Apple's private
// `system.services.systemconfiguration.network` entitlement, so direct
// `SCPreferencesCommitChanges` triggers `authenticate-admin-nonshared` password
// prompts on every start/stop and fails with `errAuthorizationInteractionNotAllowed`
// (-60008) when relaunched without interactive authorization context. Writes go
// through `/usr/sbin/networksetup` in `macos.rs` instead.
#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <errno.h>
#include <string.h>

static NSArray<NSString *> *capturedKeys(void) {
    return @[@"HTTPEnable", @"HTTPProxy", @"HTTPPort",
             @"HTTPSEnable", @"HTTPSProxy", @"HTTPSPort",
             @"SOCKSEnable", @"SOCKSProxy", @"SOCKSPort",
             @"ProxyAutoConfigEnable", @"ProxyAutoDiscoveryEnable"];
}

int cipherrelay_capture_proxy(const char *serviceName, char **result) {
    @autoreleasepool {
        if (!serviceName || !result) return EINVAL;
        *result = NULL;
        id prefs = CFBridgingRelease(SCPreferencesCreate(NULL, CFSTR("CipherRelay"), NULL));
        if (!prefs) return SCError();
        id set = CFBridgingRelease(SCNetworkSetCopyCurrent((__bridge SCPreferencesRef)prefs));
        if (!set) return SCError();
        NSArray *services = CFBridgingRelease(SCNetworkSetCopyServices((__bridge SCNetworkSetRef)set));
        NSString *target = @(serviceName);
        for (id item in services) {
            SCNetworkServiceRef service = (__bridge SCNetworkServiceRef)item;
            if (!SCNetworkServiceGetEnabled(service)) continue;
            NSString *name = (__bridge NSString *)SCNetworkServiceGetName(service);
            if (![name isEqualToString:target]) continue;
            id proxy = CFBridgingRelease(SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies));
            if (!proxy) return SCError();
            NSDictionary *config = (__bridge NSDictionary *)SCNetworkProtocolGetConfiguration((__bridge SCNetworkProtocolRef)proxy);
            NSMutableDictionary *saved = [NSMutableDictionary new];
            for (NSString *key in capturedKeys()) {
                if (config && config[key] != nil) saved[key] = config[key];
            }
            NSString *serviceID = (__bridge NSString *)SCNetworkServiceGetServiceID(service);
            NSDictionary *snapshot = @{@"service": serviceID ?: name,
                                       @"service_name": name,
                                       @"values": saved};
            NSData *data = [NSJSONSerialization dataWithJSONObject:snapshot options:0 error:nil];
            if (!data) return EINVAL;
            NSString *encoded = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            if (!encoded) return EINVAL;
            *result = strdup(encoded.UTF8String);
            return *result ? 0 : ENOMEM;
        }
        return kSCStatusNoKey;
    }
}

// Resolve a network service UUID (stored in `service` by >= 0.6.20 journals) or
// a user-defined service name to its current user-defined name in the active
// `SCNetworkSet`. Returns 0 on match, -1 when the service no longer exists in
// the active network set, or a positive OS/SC error code on failure.
int cipherrelay_resolve_service_name(const char *serviceIdOrName, char **result) {
    @autoreleasepool {
        if (!serviceIdOrName || !result) return EINVAL;
        *result = NULL;
        id prefs = CFBridgingRelease(SCPreferencesCreate(NULL, CFSTR("CipherRelay"), NULL));
        if (!prefs) return SCError() ?: EIO;
        id set = CFBridgingRelease(SCNetworkSetCopyCurrent((__bridge SCPreferencesRef)prefs));
        if (!set) return SCError() ?: EIO;
        NSArray *services = CFBridgingRelease(SCNetworkSetCopyServices((__bridge SCNetworkSetRef)set));
        NSString *query = @(serviceIdOrName);
        for (id item in services) {
            SCNetworkServiceRef service = (__bridge SCNetworkServiceRef)item;
            if (!SCNetworkServiceGetEnabled(service)) continue;
            NSString *serviceID = (__bridge NSString *)SCNetworkServiceGetServiceID(service);
            NSString *name = (__bridge NSString *)SCNetworkServiceGetName(service);
            if ((serviceID && [serviceID isEqualToString:query]) ||
                (name && [name isEqualToString:query])) {
                if (!name || name.length == 0) return -1;
                *result = strdup(name.UTF8String);
                return *result ? 0 : ENOMEM;
            }
        }
        return -1;
    }
}
