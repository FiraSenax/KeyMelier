// Queries are limited to the synthetic hosted app window.
#import <Cocoa/Cocoa.h>
#import <ApplicationServices/ApplicationServices.h>
#import <Security/Security.h>
#import <Vision/Vision.h>
static void inspect(AXUIElementRef e,NSMutableString *s,int depth,int *budget) {
    if(depth>35||--(*budget)<=0)return;
    for(NSString *a in @[@"AXTitle",@"AXDescription",@"AXValue"]){
        CFTypeRef v=NULL;
        if(AXUIElementCopyAttributeValue(e,(__bridge CFStringRef)a,&v)==kAXErrorSuccess){
            if(CFGetTypeID(v)==CFStringGetTypeID()) [s appendFormat:@" %@",(__bridge NSString *)v];
            CFRelease(v);
        }
    }
    CFTypeRef v=NULL;
    if(AXUIElementCopyAttributeValue(e,kAXChildrenAttribute,&v)==kAXErrorSuccess) {
        if(CFGetTypeID(v)==CFArrayGetTypeID())for(id child in (__bridge NSArray *)v) inspect((__bridge AXUIElementRef)child,s,depth+1,budget);
        CFRelease(v);
    }
}

static int found(NSString *s) {
    int i=0,result=0;
    for(NSString *q in @[@"Everyday key",@"Backup key",@"Old office key",@"Fixture Key 4",@"Verlauf konnte nicht"]){
        if([s localizedCaseInsensitiveContainsString:q]) result|=(1<<i);
        i++;
    }
    return result;
}

static BOOL pressCancel(AXUIElementRef e,int depth){
    if(depth>20) return NO;
    CFTypeRef title=NULL,role=NULL;
    AXUIElementCopyAttributeValue(e,kAXRoleAttribute,&role);
    AXUIElementCopyAttributeValue(e,kAXTitleAttribute,&title);
    BOOL cancel=title && role && CFEqual(role,kAXButtonRole) && CFEqual(title,CFSTR("Cancel"));
    if(title)CFRelease(title);
    if(role)CFRelease(role);
    if(cancel) return AXUIElementPerformAction(e,kAXPressAction)==kAXErrorSuccess;
    CFTypeRef children=NULL;
    AXUIElementCopyAttributeValue(e,kAXChildrenAttribute,&children);
    if(!children)return NO;
    BOOL done=NO;
    if(CFGetTypeID(children)==CFArrayGetTypeID()){
        for(id c in (__bridge NSArray *)children)if(pressCancel((__bridge AXUIElementRef)c,depth+1)){done=YES;break;}
    }
    CFRelease(children);
    return done;
}

static int dismiss(void){
    // In the disposable runner cancel only a prompt that identifies our test store.
    for(NSRunningApplication *app in NSWorkspace.sharedWorkspace.runningApplications){
        if([app.bundleIdentifier caseInsensitiveCompare:@"com.apple.securityagent"]!=NSOrderedSame || !app.bundleIdentifier)continue;
        AXUIElementRef a=AXUIElementCreateApplication(app.processIdentifier);
        CFTypeRef wins=NULL;
        AXUIElementCopyAttributeValue(a,kAXWindowsAttribute,&wins);
        CFRelease(a);
        if(!wins) continue;
        BOOL done=NO;
        if(CFGetTypeID(wins)==CFArrayGetTypeID())for(id w in (__bridge NSArray *)wins){
            AXUIElementRef win=(__bridge AXUIElementRef)w;
            NSMutableString *s=[NSMutableString new];
            int budget=40;
            inspect(win,s,0,&budget);
            if([s localizedCaseInsensitiveContainsString:@"fixture-keymelier-rc5"] &&
               [s localizedCaseInsensitiveContainsString:@"keychain"] && pressCancel(win,0)){
                done=YES;break;
            }
        }
        CFRelease(wins);
        if(done)return 0;
    }
    return 3;
}

int main(int argc,char **argv) {
 @autoreleasepool {
    const char *host=getenv("RUNNER_ENVIRONMENT");
    if(!host||strcmp(host,"github-hosted")||argc!=3) return 2;
    if(!strcmp(argv[1],"init")){
        uint8_t pwd[32];
        if(fread(pwd,1,32,stdin)!=32) return 1;
        SecKeychainRef k=NULL;
        OSStatus e=SecKeychainCreate(argv[2],sizeof(pwd),pwd,false,NULL,&k);
        if(e!=errSecSuccess)return 1;
        e=SecKeychainUnlock(k,sizeof(pwd),pwd,true);
        CFRelease(k);
        return e==errSecSuccess?0:1;
    }
    if(!strcmp(argv[1],"dismiss")) return dismiss();
    if(!strcmp(argv[1],"unlock") || !strcmp(argv[1],"state")){
        SecKeychainRef k=NULL;
        OSStatus e=SecKeychainOpen(argv[2], &k);
        if(e!=errSecSuccess)return 1;
        if(!strcmp(argv[1],"unlock")){
            uint8_t pwd[32];
            if(fread(pwd,1,32,stdin)!=32){CFRelease(k);return 1;}
            e=SecKeychainUnlock(k,sizeof(pwd),pwd,true);
        } else {
            SecKeychainStatus status;
            e=SecKeychainGetStatus(k,&status);
            if(e==errSecSuccess) puts(status&kSecUnlockStateStatus?"unlocked":"locked");
        }
        CFRelease(k);
        return e==errSecSuccess?0:1;
    }
    pid_t pid=atoi(argv[2]);
    NSRunningApplication *app=[NSRunningApplication runningApplicationWithProcessIdentifier:pid];
    if(!app || ![app.bundleIdentifier isEqualToString:@"com.keymelier.app"]) return 3;
    if(!strcmp(argv[1],"close")) return [app terminate]?0:1;
    NSMutableString *s=[NSMutableString new];
    if(AXIsProcessTrusted()){
        AXUIElementRef a=AXUIElementCreateApplication(pid);
        int budget=1200;
        inspect(a,s,0,&budget);
        CFRelease(a);
    }
    int ax=found(s);
    int ocr=0;
    if(!ax && CGPreflightScreenCaptureAccess()){
        NSArray *windows=CFBridgingRelease(CGWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly,kCGNullWindowID));
        for(NSDictionary *w in windows){
            if([w[@"kCGWindowOwnerPID"] intValue]!=pid || [w[@"kCGWindowLayer"] intValue]!=0) continue;
            NSString *num=[w[@"kCGWindowNumber"] stringValue];
            if(!num)continue;
            NSPipe *out=[NSPipe pipe];
            NSTask *t=[[NSTask alloc] init];
            t.executableURL=[NSURL fileURLWithPath:@"/usr/sbin/screencapture"];
            NSString *tmp=[NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.png",NSUUID.UUID.UUIDString]];
            t.arguments=@[@"-x",@"-l",num,tmp];t.standardOutput=out;
            if(![t launchAndReturnError:NULL])continue;
            [t waitUntilExit];
            if(t.terminationStatus!=0)continue;
            VNImageRequestHandler *h=[[VNImageRequestHandler alloc]initWithURL:[NSURL fileURLWithPath:tmp] options:@{}];
            VNRecognizeTextRequest *req=[VNRecognizeTextRequest new];
            req.recognitionLanguages=@[@"de-DE",@"en-US"];
            if([h performRequests:@[req] error:NULL]){
                for(VNRecognizedTextObservation *obs in req.results)[s appendFormat:@" %@",[obs topCandidates:1].firstObject.string];
            }
            [[NSFileManager defaultManager] removeItemAtPath:tmp error:NULL];
        }
        ocr=found(s);
    }
    printf("%d %d %d %d\n",AXIsProcessTrusted(),CGPreflightScreenCaptureAccess(),ax,ocr);
 }
 return 0;
}
