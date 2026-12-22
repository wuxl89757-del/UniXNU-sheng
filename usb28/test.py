from pathlib import Path
import sys,subprocess as sp,hashlib
p=Path(sys.argv[1]);zig=sys.argv[2]
fixed=p.name=='patched'
source=(p/'QcomDwc3.cpp').read_text()
def section(a,b):return source[source.index(a):source.index(b,source.index(a))]
# Compile actual UCSI header, role decision and role worker. Stub only IOKit, time, USB HW.
test=(p/'ucsi_host.cpp').read_text().replace('int main() {','int original() {')
test+='''
using wait_result_t=int;
#define THREAD_UNINT 0
#define kSecondScale 1000
#define kMillisecondScale 1
int gRoleLock=1;
int gVbusOn=-1;
QcomUcsi gUcsi;
bool gDeviceStackAllowed=true;
unsigned native_usb_stats[54]={};
int gHostNub=0;
int attempts=0,failures=0,waits=0,detachAt=0,ticks=0;
bool locked=false;
void IOLockLock(int){assert(!locked);locked=true;}
void IOLockUnlock(int){assert(locked);locked=false;}
void IOLockWakeup(int,int*,bool){}
void clock_interval_to_deadline(int a,int b,uint64_t *out){*out=a*b;}
'''
test+=section('enum Role {','IOLock *gRoleLock;')+section('int gRoleWanted,','Region gGlobals,')+section('void wantRole(int role)','void forceHostThread(')
test+='''
void leaveRole(int r){assert(!locked);if(r==kRoleHost)gHostNub=0;}
void enterRole(int r){assert(!locked);assert(++ticks<=20);if(r==kRoleHost){++attempts;gHostNub=attempts>failures;}}
void hostStats(){}
void IOLockSleep(int,int*,int){throw 1;}
void IOLockSleepDeadline(int,int*,uint64_t,int){
 assert(locked); if(detachAt && ++waits==detachAt){gRoleWanted=kRoleNone;return;}
 if(gHostNub||++ticks>12)throw 1;
}
'''
test+=section('void roleThread(', 'extern "C" void qcom_dwc3_vbus')
test+='''
static void rolecase(int fail,int detach){
 gHostNub=attempts=ticks=waits=0;failures=fail;detachAt=detach;locked=false;
 gRoleApplied=kRoleNone;gRoleWanted=kRoleHost;
 try{roleThread(nullptr,0);}catch(int){locked=false;}
 printf("xHCI start failures=%d detach=%d attempts=%d applied=%d running=%d\\n",fail,detach,attempts,gRoleApplied,gHostNub);
#if FIXED
 if(detach)assert(!gHostNub&&gRoleApplied==0&&attempts==1);
 else if(fail>=3)assert(attempts==3&&!gHostNub&&gRoleApplied==0);
 else assert(gHostNub&&attempts==fail+1&&gRoleApplied==kRoleHost);
#else
 if(fail&&!detach)assert(!gHostNub&&gRoleApplied==kRoleHost);
#endif
}
int main(){
 original();
 unsigned cases=0;
 for(unsigned size:{48u,528u}) {
  Ppm p;p.buffer=size;p.version=size==48?0x110:0x200;
  uint8_t out[QCOM_UCSI_MAX_MESSAGE]={},in[QCOM_UCSI_MAX_MESSAGE]={},ind[12]={};
  ucsi_put32(ind,QCOM_UCSI_OWNER);ucsi_put32(ind+8,kUcsiOpNotify);
  run(gUcsi,p,ucsi_start(&gUcsi,out),out);
  assert(gUcsi.state==kUcsiReady&&!gUcsi.connected);
  p.pending=2;p.status=(2u<<29)|(1u<<21)|(1u<<19);p.cci=kUcsiCciBusy;
  assert(ucsi_receive(&gUcsi,ind,12,out)==12);
  assert(!ucsi_receive(&gUcsi,in,p.readAnswer(in),out));
  p.cci=0;
  run(gUcsi,p,ucsi_tick(&gUcsi,out),out);cableChanged();
  printf("UCSI buffer=%u busy attach wanted=%d\\n",size,gRoleWanted);
  assert(gRoleWanted==(FIXED?kRoleHost:kRoleNone));
#if FIXED
  assert(!p.pending);
  p.status=0;
  run(gUcsi,p,ucsi_tick(&gUcsi,out),out);cableChanged();assert(gRoleWanted==kRoleNone);
  // Drop a read reply, then deliver the next watchdog read.
  p.pending=2;p.status=(4u<<29)|(1u<<21)|(1u<<19);
  assert(ucsi_receive(&gUcsi,ind,12,out)==12);
  assert(ucsi_next_ms(&gUcsi)==500);
  run(gUcsi,p,ucsi_tick(&gUcsi,out),out);cableChanged();assert(gRoleWanted==kRoleHost);
  assert(ucsi_next_ms(&gUcsi)==10000);
  for(unsigned i=0;i<400;i++){
   unsigned partner=i%8,usb=(i>>3)&1,connected=(i>>4)&1,power=(i>>5)&1;
   p.status=(partner<<29)|(usb<<21)|(power<<20)|(connected<<19);
   p.pending=(i&1)?2:0;
   size_t mark=p.log.size();
   run(gUcsi,p,(i&1)?ucsi_receive(&gUcsi,ind,12,out):ucsi_tick(&gUcsi,out),out);
   assert(gUcsi.state==kUcsiReady);cableChanged();
   int expected=connected&&usb?(partner==1?kRoleDevice:(partner==2||partner==4)?kRoleHost:kRoleNone):kRoleNone;
   assert(gRoleWanted==expected);
   for(size_t j=mark;j<p.log.size();j++)assert(p.log[j]!=kUcsiDataHost && p.log[j]!=kUcsiReset);
   cases++;
  }
  // A missing reply cannot start an unbounded retry loop.
  ucsi_start(&gUcsi,out); for(unsigned i=0;i<12;i++)ucsi_tick(&gUcsi,out);
  assert(gUcsi.state==kUcsiFailed&&!ucsi_next_ms(&gUcsi));
#endif
 }
 rolecase(0,0);rolecase(1,0);rolecase(2,0);rolecase(99,0);rolecase(2,1);
 printf("role cases=%u\\n",cases);
}
'''
(p/'test.cpp').write_text(test)
exe=p/'test.exe'
sp.run([zig,'c++','-std=c++17','-O1','-UNDEBUG','-DFIXED='+str(int(fixed)),str(p/'test.cpp'),'-o',str(exe)],check=True)
r=sp.run([str(exe.resolve())],capture_output=True,timeout=12)
print(r.stdout.decode(),r.stderr.decode(errors='ignore'),flush=True)
Path(p.name+'.log').write_bytes(r.stdout+r.stderr)
assert r.returncode==0
