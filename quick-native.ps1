param([Parameter(Mandatory=$true)][ValidateSet('capture','verify','insert')][string]$Mode)
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
try {
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Threading;
public static class VaultNative {
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [StructLayout(LayoutKind.Sequential)] struct RECT { public int l,t,r,b; }
    [StructLayout(LayoutKind.Sequential)] struct GUI { public int cbSize; public uint flags; public IntPtr active,focus,capture,menu,move,caret; public RECT rect; }
    [DllImport("user32.dll")] static extern bool GetGUIThreadInfo(uint tid, ref GUI info);
    public static string Capture() {
        IntPtr h=GetForegroundWindow(); uint pid; uint tid=GetWindowThreadProcessId(h,out pid);
        GUI g=new GUI(); g.cbSize=Marshal.SizeOf(typeof(GUI));
        if(h==IntPtr.Zero || tid==0 || pid==0 || !GetGUIThreadInfo(tid,ref g) || g.focus==IntPtr.Zero) throw new Exception();
        return h.ToInt64()+":"+g.focus.ToInt64()+":"+pid;
    }
    [StructLayout(LayoutKind.Sequential)] struct MOUSE { public int dx,dy; public uint data,flags,time; public UIntPtr extra; }
    [StructLayout(LayoutKind.Sequential)] struct KEY { public ushort vk,scan; public uint flags,time; public UIntPtr extra; }
    [StructLayout(LayoutKind.Explicit)] struct UNION { [FieldOffset(0)] public MOUSE mouse; [FieldOffset(0)] public KEY key; }
    [StructLayout(LayoutKind.Sequential)] struct INPUT { public uint type; public UNION u; }
    [DllImport("user32.dll",SetLastError=true)] static extern uint SendInput(uint n, INPUT[] inputs, int size);
    public static void Insert(string target,string value) {
        string[] parts=target.Split(':');
        if(parts.Length!=3 || String.IsNullOrEmpty(value)) throw new Exception();
        IntPtr h=new IntPtr(Int64.Parse(parts[0]));
        uint pid; GetWindowThreadProcessId(h,out pid);
        if(pid!=UInt32.Parse(parts[2]) || pid==0) throw new Exception();
        if(GetForegroundWindow()!=h) { SetForegroundWindow(h); Thread.Sleep(200); }
        if(Capture()!=target) throw new Exception();
        foreach(char c in value) {
            if(Capture()!=target) throw new Exception();
            INPUT[] a=new INPUT[2];
            a[0].type=1; a[0].u.key.scan=c; a[0].u.key.flags=4;
            a[1].type=1; a[1].u.key.scan=c; a[1].u.key.flags=6;
            if(SendInput(2,a,Marshal.SizeOf(typeof(INPUT)))!=2) throw new Exception();
        }
    }
    [DllImport("combase.dll")] static extern int RoInitialize(uint kind);
    [DllImport("combase.dll")] static extern void RoUninitialize();
    [DllImport("combase.dll",CharSet=CharSet.Unicode)] static extern int WindowsCreateString(string s,int n,out IntPtr str);
    [DllImport("combase.dll")] static extern int WindowsDeleteString(IntPtr s);
    [DllImport("combase.dll")] static extern int RoGetActivationFactory(IntPtr name,ref Guid iid,out IntPtr factory);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int Request(IntPtr self,IntPtr hwnd,IntPtr message,ref Guid iid,out IntPtr operation);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int Query(IntPtr self,ref Guid iid,out IntPtr result);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int GetInt(IntPtr self,out int value);
    static T Slot<T>(IntPtr p,int slot) where T:class {
        return Marshal.GetDelegateForFunctionPointer(Marshal.ReadIntPtr(Marshal.ReadIntPtr(p),slot*IntPtr.Size),typeof(T)) as T;
    }
    static void Check(int hr) { if(hr<0) Marshal.ThrowExceptionForHR(hr); }
    public static bool Verify() {
        IntPtr name=IntPtr.Zero,msg=IntPtr.Zero,f=IntPtr.Zero,op=IntPtr.Zero,info=IntPtr.Zero;
        int init=RoInitialize(0); if(init<0) init=RoInitialize(1); Check(init);
        try {
            string cls="Windows.Security.Credentials.UI.UserConsentVerifier";
            Check(WindowsCreateString(cls,cls.Length,out name));
            Guid interop=new Guid("39E050C3-4E74-441A-8DC0-B81104DF949C");
            Check(RoGetActivationFactory(name,ref interop,out f));
            string prompt="Verify your identity to access CypherVault";
            Check(WindowsCreateString(prompt,prompt.Length,out msg));
            Guid asyncId=new Guid("fd596ffd-2318-558f-9dbe-d21df43764a5");
            Check(Slot<Request>(f,6)(f,GetForegroundWindow(),msg,ref asyncId,out op));
            Guid infoId=new Guid("00000036-0000-0000-C000-000000000046");
            Check(Slot<Query>(op,0)(op,ref infoId,out info));
            for(int i=0;i<1200;i++) {
                int status; Check(Slot<GetInt>(info,7)(info,out status));
                if(status==1) { int result; Check(Slot<GetInt>(op,8)(op,out result)); return result==0; }
                if(status!=0) return false;
                Thread.Sleep(100);
            }
            return false;
        } finally {
            if(info!=IntPtr.Zero) Marshal.Release(info);
            if(op!=IntPtr.Zero) Marshal.Release(op);
            if(f!=IntPtr.Zero) Marshal.Release(f);
            if(msg!=IntPtr.Zero) WindowsDeleteString(msg);
            if(name!=IntPtr.Zero) WindowsDeleteString(name);
            RoUninitialize();
        }
    }
}
"@
if ($Mode -eq 'capture') {
    ConvertTo-Json -Compress -InputObject ([VaultNative]::Capture())
} elseif ($Mode -eq 'verify') {
    if (-not [VaultNative]::Verify()) { exit 1 }
    'true'
} else {
    $data = [Console]::In.ReadToEnd() | ConvertFrom-Json
    if ($data.password -isnot [string] -or $data.password -match '[\x00\r\n]') { exit 1 }
    [VaultNative]::Insert([string]$data.target,[string]$data.password)
    'true'
}
} catch { exit 1 }
