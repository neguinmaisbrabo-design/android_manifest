#!/usr/bin/env python3
"""A55-only source adaptation and final vendor_boot Binder ABI gate.
No image modification, signing changes, flash, or device access.
"""
import argparse, hashlib, json, pathlib, re, stat, struct, subprocess, tempfile
P = pathlib.Path
DEVICE_PIN = '74c527ad31fbee259b0f8102dc07ab8dbe4007bf'
CORE_PIN = '245ef44aed792314f45f58421a6c5c5fb7c06909'
RECOVERY_PIN = '1cabc50919d2587ba986f679f946f52963130fc1'
BAD_BINDER = '2339fea775c97fdeeb769ecffe79c4f6faa0e3cb'
OLD_PROFILE = '9d2f255798d78f2155abfe1a69112eae7545484e'
OLD_CGROUP = '5871a63fa23feebcf2776dd0fedad7d70b79279c'
OLD_INIT = '96e0a07814577648cad3e8e1d2b4f56a6407a6e0'
OLD_BOOT_RC = 'f9874f4cb61b9dc9e9aaec03dd68a06b71c67f77'
OLD_DEVICE_RC = '287b2f8d24e3d14fd596331ce78df707c60a16ce'

def require(ok, msg):
    if not ok: raise RuntimeError(msg)

def blob(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()

def pinned(path, expected):
    require(path.is_file() and not path.is_symlink(), f'Not a regular file: {path}')
    data=path.read_bytes()
    require(blob(data)==expected, f'Unexpected source {path}: {blob(data)}')
    return data

def revision(path):
    return subprocess.check_output(['git','-C',str(path),'rev-parse','HEAD'],text=True).strip()

def prepare(source, check_revisions=True):
    device=source/'device/samsung/a55x'; core=source/'system/core'; recovery=source/'bootable/recovery'
    if check_revisions:
        for path,pin in ((device,DEVICE_PIN),(core,CORE_PIN),(recovery,RECOVERY_PIN)):
            require(revision(path)==pin, f'Unexpected revision: {path}')
    root=device/'recovery/root'
    binder=root/'system/lib64/libbinder.so'; pinned(binder,BAD_BINDER)
    profile=root/'system/etc/task_profiles.json'; pinned(profile,OLD_PROFILE)
    profiles=core/'libprocessgroup/profiles'
    platform_profile=(profiles/'task_profiles.json').read_bytes(); json.loads(platform_profile)
    cg=profiles/'cgroups.recovery.json'; cg_old=pinned(cg,OLD_CGROUP)
    data=json.loads(cg_old)
    require(sum(x['Controller']=='schedtune' for x in data['Cgroups'])==1,'Unexpected schedtune count')
    data['Cgroups']=[x for x in data['Cgroups'] if x['Controller']!='schedtune']
    # Keep every other cgroup and its mode/ownership unchanged; no v2 migration.
    cg_new=(json.dumps(data,indent=2)+'\n').encode()
    init=recovery/'etc/init.rc'; init_old=pinned(init,OLD_INIT)
    for line in (b'import /init.recovery.service.rc\n',b'import /init.recovery.mksh.rc\n'):
        require(init_old.count(line)==1, f'Unexpected init import: {line!r}')
    init_new=init_old.replace(b'import /init.recovery.service.rc\n',b'').replace(b'import /init.recovery.mksh.rc\n',b'')
    require(init_new.count(b'service recovery /system/bin/recovery\n')==1,'Recovery service missing')
    generic=recovery/'etc/init/android.hardware.boot@1.2-service.rc'; pinned(generic,OLD_BOOT_RC)
    device_rc=root/'init.recovery.s5e8845.rc'; device_old=pinned(device_rc,OLD_DEVICE_RC)
    require(b'service boot-hal-1-2 /vendor/bin/hw/android.hardware.boot@1.2-service.a55x\n' in device_old,'Samsung boot HAL missing')
    # Preserve Samsung SLOTINFO service; suppress only the redundant generic registration.
    generic_new=b'# A55 integration: boot-hal-1-2 is defined by init.recovery.s5e8845.rc.\n'
    # The Samsung AIDL health executable is absent in the failed image; the existing
    # HIDL service is started by the device rc. Remove dead declaration only, gate its replacement in final image.
    health=b'service health /vendor/bin/hw/vendor.samsung.hardware.health-service\n    class hal\n    user root\n    group root\n    capabilities WAKE_ALARM BLOCK_SUSPEND\n    file /dev/kmsg w\n    seclabel u:r:recovery:s0\n\n'
    require(device_old.count(health)==1 and b'    start health-hal-2-1\n' in device_old,'Unexpected health declarations')
    device_new=device_old.replace(health,b'')
    # All guards passed: edit only local checked-out build inputs, never the official tree.
    binder.unlink()
    profile.write_bytes(platform_profile)
    cg.write_bytes(cg_new)
    init.write_bytes(init_new)
    generic.write_bytes(generic_new)
    device_rc.write_bytes(device_new)
    print('Removed pinned legacy Binder override; copied matching platform profiles; removed unsupported schedtune controller and redundant init definitions.')
    print('Platform task_profiles SHA256:',hashlib.sha256(platform_profile).hexdigest())
    print('No TEE, crypto, watchdog, boot HAL implementation, firmware, or security changes.')

def cpio_entries(data):
    off=0; files={}
    while off+110<=len(data):
        h=data[off:off+110]; require(h[:6] in (b'070701',b'070702'),'Invalid newc header')
        fields=[int(h[i:i+8],16) for i in range(6,110,8)]
        mode,size,namesize=fields[1],fields[6],fields[11]
        require(namesize>0 and off+110+namesize<=len(data),'Invalid cpio name')
        raw=data[off+110:off+110+namesize]; require(raw[-1:]==b'\0','Unterminated cpio name')
        name=raw[:-1].decode().removeprefix('./')
        pos=(off+110+namesize+3)&~3
        require(pos+size<=len(data),'Truncated cpio entry')
        if name=='TRAILER!!!': return files
        require(not name.startswith('/') and '..' not in P(name).parts,'Unsafe cpio name')
        require(name not in files,f'Duplicate cpio path {name}')
        files[name]=(mode,data[pos:pos+size]); off=(pos+size+3)&~3
    raise RuntimeError('Missing cpio trailer')

def unpack(image):
    b=image.read_bytes(); require(len(b)<=67108864 and b[:8]==b'VNDRBOOT','Invalid vendor_boot')
    version,page,_,_,total=struct.unpack_from('<5I',b,8)
    require(version==4 and page in (2048,4096),'Unexpected header')
    hdr,dtb=struct.unpack_from('<2I',b,2096); table,n,entry,bootconfig=struct.unpack_from('<4I',b,2112)
    align=lambda x:(x+page-1)//page*page
    base=align(hdr); tbl=base+align(total)+align(dtb)
    require(hdr==2128 and entry>=108 and n>=1 and table>=n*entry and tbl+table<=len(b),'Invalid fragment table')
    recovery=[]
    for i in range(n):
        size,off,kind=struct.unpack_from('<3I',b,tbl+i*entry)
        require(size>0 and off+size<=total,'Invalid fragment bounds')
        if kind==2:
            compressed=b[base+off:base+off+size]
            require(compressed[:4]==b'\x28\xb5\x2f\xfd','Expected Zstd')
            recovery.append(cpio_entries(subprocess.check_output(['zstd','-d','-q','-c'],input=compressed)))
    require(len(recovery)==1,'Expected one recovery fragment'); return recovery[0]

def symbol_sets(path):
    output=subprocess.check_output(['readelf','--dyn-syms','--wide',str(path)],text=True)
    defs=set(); und=set()
    for line in output.splitlines():
        f=line.split()
        if len(f)<8 or not re.fullmatch(r'\d+:',f[0]): continue
        bind,vis,ndx,name=f[4:8]; name=name.replace('@@','@')
        if ndx=='UND' and bind=='GLOBAL' and name.endswith('@LIBBINDER'): und.add(name)
        elif ndx!='UND' and bind in ('GLOBAL','WEAK') and vis in ('DEFAULT','PROTECTED'): defs.add(name)
    return defs,und

def verify(image, source=None):
    fs=unpack(image); fails=[]
    def get(name):
        require(name in fs and stat.S_ISREG(fs[name][0]),f'Missing regular file {name}')
        return fs[name][1]
    binder=get('system/lib64/libbinder.so')
    if blob(binder)==BAD_BINDER: fails.append('Exact incompatible device-tree Binder is still packaged')
    with tempfile.TemporaryDirectory() as t:
        p=P(t)/'binder'; p.write_bytes(binder); exports,_=symbol_sets(p)
        for name in ('system/bin/logd','system/bin/servicemanager','system/bin/vndservicemanager','system/lib64/libbinder_ndk.so','system/bin/recovery'):
            p.write_bytes(get(name)); _,imports=symbol_sets(p); missing=sorted(imports-exports)
            print(f'{name}: {len(imports)} versioned Binder imports, {len(missing)} unresolved')
            if missing:
                fails.extend(f'{name}: {x}' for x in missing)
        # Scope: direct LIBBINDER-versioned imports from system binaries and libs.
        # No assumption about vendor namespace or weak imports.
        for name,(mode,contents) in sorted(fs.items()):
            if not name.startswith(('system/bin/','system/lib64/')) or not stat.S_ISREG(mode) or not contents.startswith(b'\x7fELF') or b'LIBBINDER\0' not in contents: continue
            if name in ('system/bin/logd','system/bin/servicemanager','system/bin/vndservicemanager','system/lib64/libbinder_ndk.so','system/bin/recovery'): continue
            p.write_bytes(contents); _,imports=symbol_sets(p)
            fails.extend(f'{name}: {x}' for x in sorted(imports-exports))
    if source is not None:
        profile=source/'system/core/libprocessgroup/profiles/task_profiles.json'
        if get('system/etc/task_profiles.json')!=profile.read_bytes(): fails.append('Platform task profile was not packaged')
        cg=source/'system/core/libprocessgroup/profiles/cgroups.recovery.json'
        if get('system/etc/cgroups.json')!=cg.read_bytes(): fails.append('Recovery cgroups differ from corrected build input')
        init=get('system/etc/init/hw/init.rc')
        if b'import /init.recovery.service.rc\n' in init or b'import /init.recovery.mksh.rc\n' in init: fails.append('Stale init imports')
        if b'service boot-hal-1-2 ' in get('system/etc/init/android.hardware.boot@1.2-service.rc'): fails.append('Generic duplicate Boot HAL remains')
        if b'service health /vendor/bin/hw/vendor.samsung.hardware.health-service' in get('init.recovery.s5e8845.rc'): fails.append('Dead health declaration remains')
        get('system/bin/android.hardware.health@2.1-service'); get('vendor/bin/hw/android.hardware.boot@1.2-service.a55x')
    print('Packed Binder SHA256:',hashlib.sha256(binder).hexdigest())
    if fails:
        print('\n'.join(fails)); raise RuntimeError(f'Ramdisk gate failed: {len(fails)} findings')
    print('PASS: scoped Binder ABI and source packaging checks; NOT a device boot test')

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__); sub=ap.add_subparsers(dest='command',required=True)
    a=sub.add_parser('prepare'); a.add_argument('source',type=P)
    a=sub.add_parser('verify'); a.add_argument('image',type=P); a.add_argument('--source',type=P)
    a=ap.parse_args()
    if a.command=='prepare': prepare(a.source)
    else: verify(a.image,a.source)
