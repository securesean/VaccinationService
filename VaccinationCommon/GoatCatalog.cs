using System;
using System.Collections.Generic;
using System.IO;

namespace VaccinationCommon
{
    /// <summary>
    /// Built-in catalog of decoy ("goat") process profiles covering reverse-engineering tools,
    /// virtual machines / sandboxes, and antivirus / EDR products.
    /// High-impact core decoys are enabled by default; the full extended sandbox and AV/EDR
    /// catalog is pre-populated in vaccines.json with Enabled = false so users can opt in
    /// without exhausting system memory or Windows desktop heap.
    /// </summary>
    public static class GoatCatalog
    {
        public static List<GoatProfile> CreateDefaultGoats()
        {
            var goats = new List<GoatProfile>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            void AddCore(GoatProfile profile)
            {
                string normalized = SecurityHelpers.ValidateExecutableName(profile.ExecutableName);
                profile.ExecutableName = normalized;
                if (string.IsNullOrWhiteSpace(profile.OriginalFilename))
                    profile.OriginalFilename = normalized;
                if (string.IsNullOrWhiteSpace(profile.InternalName))
                    profile.InternalName = Path.GetFileNameWithoutExtension(normalized);

                if (seen.Add(normalized))
                {
                    goats.Add(profile);
                }
            }

            // =========================================================================
            // 1. Core Analysis & Reverse-Engineering Tools (Enabled by default)
            // =========================================================================
            AddCore(new GoatProfile
            {
                ExecutableName = "Wireshark.exe",
                Subdirectory = "Wireshark",
                Enabled = true,
                WindowTitle = "The Wireshark Network Analyzer",
                WindowClass = "Qt5QWindowIcon",
                FileDescription = "Wireshark",
                ProductName = "Wireshark",
                CompanyName = "The Wireshark developer community",
                FileVersion = "4.2.5.0",
                ProductVersion = "4.2.5",
                LegalCopyright = "Copyright © 1998-2024 Gerald Combs and contributors.",
                IconAccentHex = "#1679A7"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "ollydbg.exe",
                Subdirectory = "OllyDbg",
                Enabled = true,
                WindowTitle = "OllyDbg",
                WindowClass = "OLLYDBG",
                FileDescription = "OllyDbg 32-bit Assembler Level Analysing Debugger",
                ProductName = "OllyDbg",
                CompanyName = "Oleh Yuschuk",
                FileVersion = "2.0.1.0",
                ProductVersion = "2.01",
                LegalCopyright = "Copyright © 2000-2013 Oleh Yuschuk",
                IconAccentHex = "#C49A00"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "x64dbg.exe",
                Subdirectory = "x64dbg",
                Enabled = true,
                WindowTitle = "x64dbg",
                WindowClass = "Qt5QWindowIcon",
                FileDescription = "x64dbg",
                ProductName = "x64dbg",
                CompanyName = "x64dbg",
                FileVersion = "0.0.1.0",
                ProductVersion = "0.0.1",
                LegalCopyright = "Copyright © x64dbg",
                IconAccentHex = "#2E6DB4"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "ProcessHacker.exe",
                Subdirectory = "ProcessHacker",
                Enabled = true,
                WindowTitle = "Process Hacker",
                WindowClass = "ProcessHacker",
                FileDescription = "Process Hacker",
                ProductName = "Process Hacker",
                CompanyName = "Process Hacker",
                FileVersion = "2.39.0.124",
                ProductVersion = "2.39",
                LegalCopyright = "Copyright © Process Hacker",
                IconAccentHex = "#1E7F43"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "Procmon.exe",
                Subdirectory = "Sysinternals",
                Enabled = true,
                WindowTitle = "Process Monitor - Sysinternals: www.sysinternals.com",
                WindowClass = "PROCMON_WINDOW_CLASS",
                FileDescription = "Process Monitor",
                ProductName = "Sysinternals Process Monitor",
                CompanyName = "Sysinternals - www.sysinternals.com",
                FileVersion = "3.96.0.0",
                ProductVersion = "3.96",
                LegalCopyright = "Copyright © 1996-2024 Mark Russinovich and Bryce Cogswell",
                IconAccentHex = "#3A5FCD"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "Fiddler.exe",
                Subdirectory = "Fiddler",
                Enabled = true,
                WindowTitle = "Progress Telerik Fiddler Web Debugger",
                WindowClass = "FiddlerMainForm",
                FileDescription = "Fiddler Web Debugger",
                ProductName = "Fiddler",
                CompanyName = "Progress Software Corporation",
                FileVersion = "5.0.20242.10753",
                ProductVersion = "5.0.20242",
                LegalCopyright = "Copyright © 2003-2024 Progress Software Corporation",
                IconAccentHex = "#5CB85C"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "dumpcap.exe",
                Subdirectory = "Wireshark",
                Enabled = true,
                WindowTitle = "Dumpcap",
                WindowClass = "ConsoleWindowClass",
                FileDescription = "Dumpcap",
                ProductName = "Wireshark",
                CompanyName = "The Wireshark developer community",
                FileVersion = "4.2.5.0",
                ProductVersion = "4.2.5",
                LegalCopyright = "Copyright © 1998-2024 Gerald Combs and contributors.",
                IconAccentHex = "#1679A7"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "ida64.exe",
                Subdirectory = "IDA",
                Enabled = true,
                WindowTitle = "IDA - Quick start",
                WindowClass = "Qt5152QWindowIcon",
                FileDescription = "The Interactive Disassembler",
                ProductName = "IDA Pro",
                CompanyName = "Hex-Rays SA",
                FileVersion = "8.3.0.230608",
                ProductVersion = "8.3",
                LegalCopyright = "Copyright © 2023 Hex-Rays SA",
                IconAccentHex = "#7A42A8"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "ImmunityDebugger.exe",
                Subdirectory = "ImmunityDebugger",
                Enabled = true,
                WindowTitle = "Immunity Debugger",
                WindowClass = "ID",
                FileDescription = "Immunity Debugger",
                ProductName = "Immunity Debugger",
                CompanyName = "Immunity Inc.",
                FileVersion = "1.85.0.0",
                ProductVersion = "1.85",
                LegalCopyright = "Copyright © Immunity Inc.",
                IconAccentHex = "#B02A37"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "procexp.exe",
                Subdirectory = "Sysinternals",
                Enabled = true,
                WindowTitle = "Process Explorer - Sysinternals: www.sysinternals.com",
                WindowClass = "PROCEXPL",
                FileDescription = "Sysinternals Process Explorer",
                ProductName = "Sysinternals Process Explorer",
                CompanyName = "Sysinternals - www.sysinternals.com",
                FileVersion = "17.06.0.0",
                ProductVersion = "17.06",
                LegalCopyright = "Copyright © 1998-2024 Mark Russinovich",
                IconAccentHex = "#2B6CB0"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "Proxifier.exe",
                Subdirectory = "Proxifier",
                Enabled = true,
                WindowTitle = "Proxifier",
                WindowClass = "ProxifierMainWindow",
                FileDescription = "Proxifier",
                ProductName = "Proxifier",
                CompanyName = "Initex",
                FileVersion = "4.11.0.0",
                ProductVersion = "4.11",
                LegalCopyright = "Copyright © Initex",
                IconAccentHex = "#319795"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "HTTPDebuggerUI.exe",
                Subdirectory = "HTTPDebugger",
                Enabled = false,
                WindowTitle = "HTTP Debugger Pro",
                WindowClass = "HTTPDebuggerProWindow",
                FileDescription = "HTTP Debugger Pro",
                ProductName = "HTTP Debugger Pro",
                CompanyName = "HttpDebugger.com",
                FileVersion = "9.0.0.0",
                ProductVersion = "9.0",
                LegalCopyright = "Copyright © HttpDebugger.com",
                IconAccentHex = "#D9534F"
            });

            // =========================================================================
            // 2. Core Hypervisor, VM & Sandbox Decoys (Enabled by default)
            // =========================================================================
            AddCore(new GoatProfile
            {
                ExecutableName = "VBoxTray.exe",
                Subdirectory = "VirtualBox",
                Enabled = true,
                WindowTitle = "VBoxTrayToolWnd",
                WindowClass = "VBoxTrayToolWndClass",
                FileDescription = "VirtualBox Guest Additions Tray Application",
                ProductName = "Oracle VM VirtualBox Guest Additions",
                CompanyName = "Oracle Corporation",
                FileVersion = "7.0.14.161095",
                ProductVersion = "7.0.14",
                LegalCopyright = "Copyright © 2009-2024 Oracle Corporation",
                IconAccentHex = "#2068A8"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "VBoxService.exe",
                Subdirectory = "VirtualBox",
                Enabled = true,
                WindowTitle = "VirtualBox Guest Additions Service",
                WindowClass = "VBoxServiceWndClass",
                FileDescription = "VirtualBox Guest Additions Service",
                ProductName = "Oracle VM VirtualBox Guest Additions",
                CompanyName = "Oracle Corporation",
                FileVersion = "7.0.14.161095",
                ProductVersion = "7.0.14",
                LegalCopyright = "Copyright © 2009-2024 Oracle Corporation",
                IconAccentHex = "#2068A8"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "vmtoolsd.exe",
                Subdirectory = "VMware",
                Enabled = true,
                WindowTitle = "VMware Tools Core Service",
                WindowClass = "VMwareToolsDaemonClass",
                FileDescription = "VMware Tools Core Service",
                ProductName = "VMware Tools",
                CompanyName = "VMware, Inc.",
                FileVersion = "12.4.0.46148",
                ProductVersion = "12.4.0",
                LegalCopyright = "Copyright © VMware, Inc.",
                IconAccentHex = "#5A67D8"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "qemu-ga.exe",
                Subdirectory = "QEMU",
                Enabled = true,
                WindowTitle = "QEMU Guest Agent",
                WindowClass = "QemuGuestAgentClass",
                FileDescription = "QEMU Guest Agent",
                ProductName = "QEMU",
                CompanyName = "QEMU Project",
                FileVersion = "8.2.0.0",
                ProductVersion = "8.2.0",
                LegalCopyright = "Copyright © QEMU Project",
                IconAccentHex = "#DD6B20"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "AgentSimulator.exe",
                Subdirectory = "Sandbox",
                Enabled = true,
                WindowTitle = "Agent Simulator",
                WindowClass = "AgentSimulatorClass",
                FileDescription = "Sandbox Agent Simulator",
                ProductName = "Sandbox Agent Simulator",
                CompanyName = "Analysis Sandbox",
                FileVersion = "1.0.0.0",
                ProductVersion = "1.0",
                IconAccentHex = "#805AD5"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "sandbox.exe",
                Subdirectory = "Sandbox",
                Enabled = true,
                WindowTitle = "Sandbox Monitor",
                WindowClass = "SandboxMonitorClass",
                FileDescription = "Sandbox Environment Monitor",
                ProductName = "Sandbox",
                CompanyName = "Sandbox Analysis",
                FileVersion = "1.0.0.0",
                ProductVersion = "1.0",
                IconAccentHex = "#805AD5"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "sample.exe",
                Subdirectory = "Sandbox",
                Enabled = true,
                WindowTitle = "Sample Runner",
                WindowClass = "SampleRunnerClass",
                FileDescription = "Sample Analysis Host",
                ProductName = "Sandbox",
                CompanyName = "Sandbox Analysis",
                FileVersion = "1.0.0.0",
                ProductVersion = "1.0",
                IconAccentHex = "#805AD5"
            });
            // Disabled by default: Windows 11 24H2+ sysmain.sdb contains an AppCompat hard block
            // ({bb1631a8-d188-44e9-9998-be14c18ab24c}) matching SbieCtrl.exe with CompanyName="*Sandboxie*"
            // and binary ProductVersion <= 5.68.0.65535, causing Program Compatibility Assistant (pcaui.exe)
            // to block execution on launch. See docs/pca-sbiectrl-analysis/ for full analysis.
            AddCore(new GoatProfile
            {
                ExecutableName = "SbieCtrl.exe",
                Subdirectory = "Sandboxie",
                Enabled = false,
                // WindowTitle = "Sandboxie Control",
                // WindowClass = "SandboxieControlWndClass",
                // FileDescription = "Sandboxie Control",
                // ProductName = "Sandboxie",
                // CompanyName = "Sandboxie-Plus",
                // FileVersion = "5.68.0.0",
                // ProductVersion = "5.68",
                IconAccentHex = "#D69E2E"
            });

            // =========================================================================
            // 3. Core AV & Modern EDR Decoys (Enabled by default; non-OS-conflicting)
            // =========================================================================
            AddCore(new GoatProfile
            {
                ExecutableName = "avp.exe",
                Subdirectory = "AV",
                Enabled = true,
                WindowTitle = "Kaspersky Anti-Virus",
                WindowClass = "AVP.Product_Notification",
                FileDescription = "Kaspersky Anti-Virus",
                ProductName = "Kaspersky Endpoint Security",
                CompanyName = "AO Kaspersky Lab",
                FileVersion = "12.5.0.539",
                ProductVersion = "12.5",
                IconAccentHex = "#006D5C"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "kav.exe",
                Subdirectory = "AV",
                Enabled = true,
                WindowTitle = "Kaspersky Anti-Virus",
                WindowClass = "KAVMainWindowClass",
                FileDescription = "Kaspersky Anti-Virus",
                ProductName = "Kaspersky Anti-Virus",
                CompanyName = "AO Kaspersky Lab",
                FileVersion = "21.17.7.539",
                ProductVersion = "21.17",
                IconAccentHex = "#006D5C"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "CSFalconService.exe",
                Subdirectory = "EDR",
                Enabled = true,
                WindowTitle = "CrowdStrike Falcon Sensor Service",
                WindowClass = "CSFalconServiceClass",
                FileDescription = "CrowdStrike Falcon Sensor Service",
                ProductName = "CrowdStrike Falcon",
                CompanyName = "CrowdStrike, Inc.",
                FileVersion = "7.14.18407.0",
                ProductVersion = "7.14",
                IconAccentHex = "#E53E3E"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "SentinelAgent.exe",
                Subdirectory = "EDR",
                Enabled = true,
                WindowTitle = "SentinelOne Agent",
                WindowClass = "SentinelAgentClass",
                FileDescription = "SentinelOne Endpoint Protection Agent",
                ProductName = "SentinelOne",
                CompanyName = "SentinelOne",
                FileVersion = "23.4.3.297",
                ProductVersion = "23.4",
                IconAccentHex = "#6B46C1"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "cb.exe",
                Subdirectory = "EDR",
                Enabled = true,
                WindowTitle = "Carbon Black Sensor",
                WindowClass = "CarbonBlackSensorClass",
                FileDescription = "Carbon Black EDR Sensor",
                ProductName = "VMware Carbon Black EDR",
                CompanyName = "VMware, Inc.",
                FileVersion = "7.5.0.1942",
                ProductVersion = "7.5",
                IconAccentHex = "#2D3748"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "MBAMService.exe",
                Subdirectory = "AV",
                Enabled = true,
                WindowTitle = "Malwarebytes Service",
                WindowClass = "MBAMServiceClass",
                FileDescription = "Malwarebytes Service",
                ProductName = "Malwarebytes",
                CompanyName = "Malwarebytes",
                FileVersion = "5.1.6.117",
                ProductVersion = "5.1",
                IconAccentHex = "#0D6EFD"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "CylanceSvc.exe",
                Subdirectory = "EDR",
                Enabled = true,
                WindowTitle = "CylancePROTECT Service",
                WindowClass = "CylanceSvcClass",
                FileDescription = "CylancePROTECT Service",
                ProductName = "BlackBerry Protect",
                CompanyName = "BlackBerry Limited",
                FileVersion = "3.1.1000.0",
                ProductVersion = "3.1",
                IconAccentHex = "#38A169"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "Tanium.exe",
                Subdirectory = "EDR",
                Enabled = true,
                WindowTitle = "Tanium Endpoint Agent",
                WindowClass = "TaniumAgentClass",
                FileDescription = "Tanium Client",
                ProductName = "Tanium",
                CompanyName = "Tanium Inc.",
                FileVersion = "7.4.9.1046",
                ProductVersion = "7.4",
                IconAccentHex = "#C53030"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "ekrn.exe",
                Subdirectory = "AV",
                Enabled = true,
                WindowTitle = "ESET Service",
                WindowClass = "ESETServiceClass",
                FileDescription = "ESET Service",
                ProductName = "ESET Security",
                CompanyName = "ESET, spol. s r.o.",
                FileVersion = "17.1.13.0",
                ProductVersion = "17.1",
                IconAccentHex = "#00A19A"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "bdagent.exe",
                Subdirectory = "AV",
                Enabled = true,
                WindowTitle = "Bitdefender Agent",
                WindowClass = "BitdefenderAgentClass",
                FileDescription = "Bitdefender Agent",
                ProductName = "Bitdefender",
                CompanyName = "Bitdefender",
                FileVersion = "27.0.35.151",
                ProductVersion = "27.0",
                IconAccentHex = "#C00000"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "AvastSvc.exe",
                Subdirectory = "AV",
                Enabled = true,
                WindowTitle = "Avast Service",
                WindowClass = "AvastSvcClass",
                FileDescription = "Avast Antivirus Service",
                ProductName = "Avast Antivirus",
                CompanyName = "Avast Software",
                FileVersion = "24.5.9153.0",
                ProductVersion = "24.5",
                IconAccentHex = "#FF7800"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "mcshield.exe",
                Subdirectory = "AV",
                Enabled = true,
                WindowTitle = "McAfee On-Access Scanner",
                WindowClass = "McShieldClass",
                FileDescription = "McAfee On-Access Scanner Service",
                ProductName = "McAfee Endpoint Security",
                CompanyName = "McAfee, LLC",
                FileVersion = "10.7.0.0",
                ProductVersion = "10.7",
                IconAccentHex = "#C01818"
            });
            AddCore(new GoatProfile
            {
                ExecutableName = "antivirus.exe",
                Subdirectory = "AV",
                Enabled = true,
                WindowTitle = "Antivirus Protection",
                WindowClass = "AntivirusMainClass",
                FileDescription = "Antivirus Real-Time Monitor",
                ProductName = "Antivirus",
                CompanyName = "Security Suite",
                FileVersion = "1.0.0.0",
                ProductVersion = "1.0",
                IconAccentHex = "#2F855A"
            });

            // =========================================================================
            // 4. Extended Sandbox, Emulator & Analysis Catalog (Opt-in via vaccines.json)
            // =========================================================================
            AddCatalogBatch(goats, seen, ExtendedSandboxAndAnalysisProcesses, "Sandbox", enabled: false);

            // =========================================================================
            // 5. Extended Modern EDR & Telemetry Catalog (Opt-in via vaccines.json)
            // =========================================================================
            AddCatalogBatch(goats, seen, ExtendedModernEdrProcesses, "EDR", enabled: false);

            // =========================================================================
            // 6. Extended Antivirus & Security Software Catalog (Opt-in via vaccines.json)
            // =========================================================================
            AddCatalogBatch(goats, seen, ExtendedAntivirusProcesses, "AV", enabled: false);

            return goats;
        }

        private static void AddCatalogBatch(
            List<GoatProfile> target,
            HashSet<string> seen,
            string[] executableNames,
            string subdirectory,
            bool enabled)
        {
            foreach (string rawName in executableNames)
            {
                if (string.IsNullOrWhiteSpace(rawName)) continue;

                string normalized;
                try
                {
                    normalized = SecurityHelpers.ValidateExecutableName(rawName);
                }
                catch (ArgumentException)
                {
                    continue;
                }

                if (!seen.Add(normalized))
                    continue;

                string stem = Path.GetFileNameWithoutExtension(normalized);
                target.Add(new GoatProfile
                {
                    ExecutableName = normalized,
                    Subdirectory = subdirectory,
                    Enabled = enabled,
                    WindowTitle = stem,
                    WindowClass = stem + "WndClass",
                    OriginalFilename = normalized,
                    InternalName = stem
                });
            }
        }

        private static readonly string[] ExtendedSandboxAndAnalysisProcesses =
        {
            // Requested sandbox & emulator process names
            "sample.exe", "bot.exe", "sandbox.exe", "malware.exe", "test.exe", "klavme.exe",
            "myapp.exe", "testapp.exe", "AgentSimulator.exe", "BehaviorDumper", "BennyDB.exe",
            "ctfmon.exe", "fakepos_bin", "FrzState2k", "qemu-ga.exe", "ImmunityDebugger.exe",
            "KMS Server Service.exe", "ProcessHacker", "procexp", "Proxifier.exe", "tcpdump",
            "VBoxService", "VBoxTray.exe", "VmRemoteGuest", "vmtoolsd", "VMware2B.exe",
            "VzService.exe", "winace",

            // Additional common sandbox / hypervisor / analysis tool processes
            "x32dbg.exe", "Procmon64.exe", "procexp64.exe", "SystemInformer.exe",
            "SbieSvc.exe", "joeboxcontrol.exe", "joeboxserver.exe", "vmwaretray.exe",
            "vmwareuser.exe", "prl_tools.exe", "prl_cc.exe", "xenservice.exe",
            "fakenet.exe", "dnSpy.exe", "pestudio.exe", "Tcpview.exe", "Autoruns.exe",
            "regshot.exe", "apimonitor-x64.exe", "apimonitor-x86.exe", "CuckooAgent.exe",
            "cape.exe", "anyrun.exe", "ida.exe", "idag.exe", "idag64.exe", "idaw.exe",
            "idaw64.exe", "scylla.exe", "scylla_x64.exe", "scylla_x86.exe", "protection_id.exe",
            "windbg.exe", "ImportREC.exe", "PETools.exe", "ResourceHacker.exe", "charles.exe"
        };

        private static readonly string[] ExtendedModernEdrProcesses =
        {
            "CSFalconContainer.exe", "SentinelCtl.exe", "SentinelServiceHost.exe",
            "cyserver.exe", "cyvera.exe", "traps.exe", "RepMgr.exe", "TaniumClient.exe",
            "TaniumCX.exe", "Elastic-Agent.exe", "elastic-endpoint.exe",
            "SophosHealth.exe", "SophosUI.exe", "SophosFS.exe", "SophosFileScanner.exe",
            "xagt.exe", "xagtnotif.exe", "edpa.exe", "osqueryd.exe", "HuntressAgent.exe",
            "HuntressRio.exe", "wazuh-agent.exe", "ossec-agent.exe", "QualysAgent.exe",
            "ir_agent.exe", "MsSense.exe", "SenseCncProxy.exe", "SenseIR.exe",
            "ds_agent.exe", "CoreServiceShell.exe", "redcloak.exe", "OmniAgent.exe",
            "CrAmTray.exe", "AmSvc.exe", "minionhost.exe", "PylumLoader.exe", "CrsSvc.exe"
        };

        private static readonly string[] ExtendedAntivirusProcesses =
        {
            // Requested AV short list & comprehensive AV/security software lists (deduplicated at runtime)
            "kav.exe", "avpcc.exe", "_avpm.exe", "avp32.exe", "avp.exe", "antivirus.exe",
            "fsav.exe", "norton.exe", "msmpeng.exe", "mrt.exe", "output.exe",

            "Tanium.exe", "360RP.exe", "360SD.exe", "360Safe.exe", "360leakfixer.exe", "360tray.exe",
            "AAWTray.exe", "ACAAS.exe", "ACAEGMgr.exe", "ACAIS.exe", "AClntUsr.EXE", "ALERT.EXE",
            "ALERTSVC.EXE", "ALMon.exe", "ALUNotify.exe", "ALUpdate.exe", "ALsvc.exe", "AVENGINE.exe",
            "AVGCHSVX.EXE", "AVGCSRVX.EXE", "AVGIDSAgent.exe", "AVGIDSMonitor.exe", "AVGIDSUI.exe",
            "AVGIDSWatcher.exe", "AVGNSX.EXE", "AVKProxy.exe", "AVKService.exe", "AVKTray.exe",
            "AVKWCtl.exe", "AVPDTAgt.exe", "AcctMgr.exe", "Ad-Aware.exe", "Ad-Aware2007.exe",
            "AddressExport.exe", "AdminServer.exe", "Administrator.exe", "AeXAgentUIHost.exe",
            "AeXNSAgent.exe", "AeXNSRcvSvc.exe", "AlogServ.exe", "AluSchedulerSvc.exe", "AnVir.exe",
            "AppSvc32.exe", "AtrsHost.exe", "Auth8021x.exe", "AvastSvc.exe", "AvastUI.exe",
            "Avconsol.exe", "AvpM.exe", "Avsynmgr.exe", "Avtask.exe", "BLACKD.exe",
            "BWMeterConSvc.exe", "CAAntiSpyware.exe", "CALogDump.exe", "CAPPActiveProtection.exe",
            "CB.exe", "CCAP.EXE", "CCenter.exe", "CClaw.exe", "CLPS.exe", "CLPSLA.exe", "CLPSLS.exe",
            "CNTAoSMgr.exe", "CPntSrv.exe", "CTDataLoad.exe", "CertificationManagerServiceNT.exe",
            "ClShield.exe", "ClamTray.exe", "ClamWin.exe", "Console.exe", "CylanceUI.exe",
            "DAO_Log.exe", "DLService.exe", "DLTray.EXE", "DRWAGNTD.EXE", "DRWAGNUI.EXE",
            "DRWEB32W.EXE", "DRWEBSCD.EXE", "DRWEBUPW.EXE", "DRWINST.EXE", "DSMain.exe",
            "DWHWizrd.exe", "DefWatch.exe", "DolphinCharge.exe", "EHttpSrv.exe", "EMET_Agent.exe",
            "EMET_Service.exe", "EMLPROUI.exe", "EMLPROXY.exe", "EMLibUpdateAgentNT.exe",
            "ETConsole3.exe", "ETCorrel.exe", "ETLogAnalyzer.exe", "ETReporter.exe", "ETRssFeeds.exe",
            "EUQMonitor.exe", "EndPointSecurity.exe", "EngineServer.exe", "EntityMain.exe",
            "EtScheduler.exe", "EtwControlPanel.exe", "EventParser.exe", "FAMEH32.exe", "FCDBLog.exe",
            "FCH32.exe", "FPAVServer.exe", "FProtTray.exe", "FSCUIF.exe", "FSHDLL32.exe", "FSM32.exe",
            "FSMA32.exe", "FSMB32.exe", "FWCfg.exe", "FireSvc.exe", "FireTray.exe", "FirewallGUI.exe",
            "ForceField.exe", "FortiProxy.exe", "FortiTray.exe", "FortiWF.exe", "FrameworkService.exe",
            "FreeProxy.exe", "GDFirewallTray.exe", "GDFwSvc.exe", "HWAPI.exe", "ISNTSysMonitor.exe",
            "ISSVC.exe", "ISWMGR.exe", "ITMRTSVC.exe", "ITMRT_SupportDiagnostics.exe", "ITMRT_TRACE.exe",
            "IcePack.exe", "IdsInst.exe", "InoNmSrv.exe", "InoRT.exe", "InoRpc.exe", "InoTask.exe",
            "InoWeb.exe", "IsntSmtp.exe", "KABackReport.exe", "KANMCMain.exe", "KAVFS.EXE",
            "KAVStart.exe", "KLNAGENT.EXE", "KMailMon.exe", "KNUpdateMain.exe", "KPFWSvc.exe",
            "KSWebShield.exe", "KVMonXP.exe", "KVMonXP_2.exe", "KVSrvXP.exe", "KWSProd.exe",
            "KWatch.exe", "KavAdapterExe.exe", "KeyPass.exe", "KvXP.exe", "LUALL.EXE",
            "LWDMServer.exe", "LockApp.exe", "LockAppHost.exe", "LogGetor.exe", "MCSHIELD.EXE",
            "MCUI32.exe", "MSASCui.exe", "MSASCuiL.exe", "ManagementAgentNT.exe",
            "McAfeeDataBackup.exe", "McEPOC.exe", "McEPOCfg.exe", "McNASvc.exe", "McProxy.exe",
            "McScript_InUse.exe", "McWCE.exe", "McWCECfg.exe", "Mctray.exe", "MgntSvc.exe",
            "MpCmdRun.exe", "MpfAgent.exe", "MpfSrv.exe", "NAIlgpip.exe", "NAVAPSVC.EXE",
            "NAVAPW32.EXE", "NCDaemon.exe", "NIP.exe", "NJeeves.exe", "NLClient.exe", "NMAGENT.EXE",
            "NOD32view.exe", "NPFMSG.exe", "NPROTECT.EXE", "NRMENCTB.exe", "NSMdtr.exe",
            "NTRtScan.exe", "NVCOAS.exe", "NVCSched.exe", "NavShcom.exe", "NaveCtrl.exe",
            "NaveLog.exe", "NaveSP.exe", "Navw32.exe", "Navwnt.exe", "Npfmsg2.exe", "Npfsvice.exe",
            "NscTop.exe", "Nymse.exe", "OLFSNT40.EXE", "OMSLogManager.exe", "ONLINENT.exe",
            "ONLNSVC.exe", "OfcPfwSvc.exe", "PASystemTray.exe", "PAVFNSVR.exe", "PAVSRV51.exe",
            "PNmSrv.exe", "POPROXY.EXE", "PPClean.exe", "PPCtlPriv.exe", "PQIBrowser.exe",
            "PSHost.exe", "PSIMSVC.EXE", "PXEMTFTP.exe", "PadFSvr.exe", "Pagent.exe", "Pagentwd.exe",
            "PavBckPT.exe", "PavPrSrv.exe", "PavProt.exe", "PavReport.exe", "Pavkre.exe",
            "PcCtlCom.exe", "PcScnSrv.exe", "PccNTMon.exe", "PccNTUpd.exe", "PpPpWallRun.exe",
            "PrintDevice.exe", "ProUtil.exe", "PsCtrlS.exe", "PwdFiltHelp.exe", "Qoeloader.exe",
            "RAVMOND.exe", "RAVXP.exe", "RNReport.exe", "RPCServ.exe", "RSSensor.exe", "RTVscan.exe",
            "RapApp.exe", "Rav.exe", "RavAlert.exe", "RavMon.exe", "RavService.exe", "RavStub.exe",
            "RavTask.exe", "RavTray.exe", "RavUpdate.exe", "RealMon.exe", "RedirSvc.exe",
            "RegMech.exe", "ReporterSvc.exe", "RouterNT.exe", "SAFeService.exe", "SAService.exe",
            "SAVAdminService.exe", "SAVFMSESp.exe", "SAVMain.exe", "SAVScan.exe", "SCANMSG.exe",
            "SCANWSCS.exe", "SCFManager.exe", "SCFService.exe", "SCFTray.exe", "SDTrayApp.exe",
            "SEVINST.EXE", "SMEX_ActiveUpdate.exe", "SMEX_Master.exe", "SMEX_RemoteConf.exe",
            "SMEX_SystemWatch.exe", "SMSECtrl.exe", "SMSELog.exe", "SMSESJM.exe", "SMSESp.exe",
            "SMSESrv.exe", "SMSETask.exe", "SMSEUI.exe", "SNAC.EXE", "SNDMon.exe", "SNDSrvc.exe",
            "SPBBCSvc.exe", "SPIDERML.EXE", "SPIDERNT.EXE", "SSM.exe", "SSScheduler.exe",
            "SVCharge.exe", "SVDealer.exe", "SVFrame.exe", "SVTray.exe", "SWNETSUP.EXE",
            "SavRoam.exe", "SavService.exe", "SavUI.exe", "ScanMailOutLook.exe", "SeAnalyzerTool.exe",
            "SemSvc.exe", "SescLU.exe", "SetupGUIMngr.exe", "SiteAdv.exe", "Smc.exe", "SmcGui.exe",
            "SnHwSrv.exe", "SnICheckAdm.exe", "SnIcon.exe", "SnSrv.exe", "SnicheckSrv.exe",
            "SpIDerAgent.exe", "SpntSvc.exe", "SpyEmergency.exe", "SpyEmergencySrv.exe", "StOPP.exe",
            "StWatchDog.exe", "SymCorpUI.exe", "SymSPort.exe", "TBMon.exe", "TFGui.exe",
            "TFService.exe", "TFTray.exe", "TFun.exe", "TIASPN~1.EXE", "TSAnSrf.exe", "TSAtiSy.exe",
            "TScutyNT.exe", "TSmpNT.exe", "TmListen.exe", "TmPfw.exe", "Tmntsrv.exe", "Traflnsp.exe",
            "TrapTrackerMgr.exe", "UPSCHD.exe", "UcService.exe", "UdaterUI.exe", "UmxAgent.exe",
            "UmxCfg.exe", "UmxFwHlp.exe", "UmxPol.exe", "Up2date.exe", "UpdaterUI.exe", "UrlLstCk.exe",
            "UserActivity.exe", "UserAnalysis.exe", "UsrPrmpt.exe", "V3Medic.exe", "V3Svc.exe",
            "VPC32.exe", "VPDN_LU.exe", "VPTray.exe", "VSStat.exe", "VsTskMgr.exe", "WEBPROXY.EXE",
            "WFXCTL32.EXE", "WFXMOD32.EXE", "WFXSNT40.EXE", "WebScanX.exe", "WinRoute.exe",
            "WrSpySetup.exe", "ZLH.exe", "Zanda.exe", "ZhuDongFangYu.exe", "_avp32.exe", "_avpcc.exe",
            "aAvgApi.exe", "aawservice.exe", "acaif.exe", "ackwin32.exe", "aclient.exe", "adaware.exe",
            "advxdwin.exe", "aexsvc.exe", "aexswdusr.exe", "aflogvw.exe", "afwServ.exe",
            "agentsvr.exe", "agentw.exe", "ahnrpt.exe", "ahnsd.exe", "ahnsdsv.exe", "alevir.exe",
            "amon9x.exe", "amswmagt.exe", "anti-trojan.exe", "antiarp.exe", "ants.exe", "aphost.exe",
            "apimonitor.exe", "aplica32.exe", "aps.exe", "apvxdwin.exe", "arr.exe", "ashAvast.exe",
            "ashBug.exe", "ashChest.exe", "ashCmd.exe", "ashDisp.exe", "ashEnhcd.exe", "ashLogV.exe",
            "ashMaiSv.exe", "ashPopWz.exe", "ashQuick.exe", "ashServ.exe", "ashSimp2.exe",
            "ashSimpl.exe", "ashSkPcc.exe", "ashSkPck.exe", "ashUpd.exe", "ashWebSv.exe",
            "asupport.exe", "aswDisp.exe", "aswRegSvr.exe", "aswServ.exe", "aswUpdSv.exe",
            "aswWebSv.exe", "atcon.exe", "atguard.exe", "atro55en.exe", "atupdater.exe", "atwatch.exe",
            "atwsctsk.exe", "au.exe", "aupdate.exe", "aupdrun.exe", "aus.exe",
            "auto-protect.nav80try.exe", "autodown.exe", "autotrace.exe", "autoup.exe",
            "autoupdate.exe", "avadmin.exe", "avcenter.exe", "avconfig.exe", "ave32.exe", "avesvc.exe",
            "avfwsvc.exe", "avgam.exe", "avgamsvr.exe", "avgas.exe", "avgcc.exe", "avgcc32.exe",
            "avgctrl.exe", "avgdiag.exe", "avgemc.exe", "avgfws8.exe", "avgfws9.exe", "avgfwsrv.exe",
            "avginet.exe", "avgmsvr.exe", "avgnt.exe", "avgregcl.exe", "avgrssvc.exe", "avgrsx.exe",
            "avgscanx.exe", "avgserv.exe", "avgserv9.exe", "avgsystx.exe", "avgtray.exe",
            "avguard.exe", "avgui.exe", "avgupd.exe", "avgupdln.exe", "avgupsvc.exe", "avgvv.exe",
            "avgw.exe", "avgwb.exe", "avgwdsvc.exe", "avgwizfw.exe", "avkpop.exe", "avkserv.exe",
            "avkwctl9.exe", "avltmain.exe", "avmailc.exe", "avmcdlg.exe", "avnotify.exe", "avnt.exe",
            "avpdos32.exe", "avpexec.exe", "avpncc.exe", "avps.exe", "avptc32.exe", "avpupd.exe",
            "avscan.exe", "avsched32.exe", "avserver.exe", "avshadow.exe", "avwebgrd.exe",
            "avwin.exe", "avwin95.exe", "avwinnt.exe", "avwupd.exe", "avwupd32.exe", "avwupsrv.exe",
            "avxmonitor9x.exe", "avxmonitornt.exe", "avxquar.exe", "backweb.exe", "bargains.exe",
            "basfipm.exe", "bd_professional.exe", "bdagent.exe", "bdc.exe", "bdlite.exe", "bdmcon.exe",
            "bdss.exe", "bdsubmit.exe", "beagle.exe", "belt.exe", "bidef.exe", "bidserver.exe",
            "bipcp.exe", "bipcpevalsetup.exe", "bisp.exe", "blackice.exe", "blink.exe", "blss.exe",
            "bmrt.exe", "bootconf.exe", "bootwarn.exe", "borg2.exe", "bpc.exe", "bpk.exe",
            "brasil.exe", "bs120.exe", "bundle.exe", "bvt.exe", "bwgo0000.exe", "ca.exe", "caav.exe",
            "caavcmdscan.exe", "caavguiscan.exe", "caf.exe", "cafw.exe", "caissdt.exe", "capfaem.exe",
            "capfasem.exe", "capfsem.exe", "capmuamagt.exe", "casc.exe", "casecuritycenter.exe",
            "caunst.exe", "cavrep.exe", "cavrid.exe", "cavscan.exe", "cavtray.exe", "ccApp.exe",
            "ccEvtMgr.exe", "ccLgView.exe", "ccProxy.exe", "ccSetMgr.exe", "ccSvcHst.exe",
            "ccnfagent.exe", "ccprovsp.exe", "ccpxysvc.exe", "ccschedulersvc.exe", "ccsmagtd.exe",
            "ccsystemreport.exe", "cctray.exe", "ccupdate.exe", "cdp.exe", "cfd.exe",
            "cfftplugin.exe", "cfgwiz.exe", "cfiadmin.exe", "cfiaudit.exe", "cfinet.exe",
            "cfinet32.exe", "cfnotsrvd.exe", "cfp.exe", "cfpconfg.exe", "cfpconfig.exe",
            "cfplogvw.exe", "cfpsbmit.exe", "cfpupdat.exe", "cfsmsmd.exe", "checkup.exe", "cka.exe",
            "clamscan.exe", "claw95.exe", "claw95cf.exe", "clean.exe", "cleaner.exe", "cleaner3.exe",
            "cleanpc.exe", "cleanup.exe", "click.exe", "cmdagent.exe", "cmdinstall.exe", "cmesys.exe",
            "cmgrdian.exe", "cmon016.exe", "comHost.exe", "connectionmonitor.exe",
            "control_panel.exe", "cpd.exe", "cpdclnt.exe", "cpf.exe", "cpf9x206.exe", "cpfnt206.exe",
            "crashrep.exe", "csacontrol.exe", "csinject.exe", "csinsm32.exe", "csinsmnt.exe",
            "csrss_tc.exe", "ctrl.exe", "cv.exe", "cwnb181.exe", "cwntdwmo.exe", "cz.exe",
            "datemanager.exe", "dbserv.exe", "dbsrv9.exe", "dcomx.exe", "defalert.exe",
            "defscangui.exe", "deloeminfs.exe", "deputy.exe", "diskmon.exe", "divx.exe",
            "djsnetcn.exe", "dllcache.exe", "dllreg.exe", "doors.exe", "doscan.exe", "dpf.exe",
            "dpfsetup.exe", "dpps2.exe", "drwatson.exe", "drweb.exe", "drweb32.exe", "drweb386.exe",
            "drwebcgp.exe", "drwebcom.exe", "drwebdc.exe", "drwebmng.exe", "drwebwcl.exe",
            "drwebwin.exe", "drwupgrade.exe", "dssagent.exe", "dvp95.exe", "dvp95_0.exe",
            "dwengine.exe", "dwwin.exe", "ecengine.exe", "edisk.exe", "efpeadm.exe", "egui.exe",
            "ekrn.exe", "elogsvc.exe", "emsw.exe", "ent.exe", "era.exe", "esafe.exe", "escanhnt.exe",
            "escanv95.exe", "esecagntservice.exe", "esecservice.exe", "esmagent.exe", "espwatch.exe",
            "etagent.exe", "ethereal.exe", "etrustcipe.exe", "evpn.exe", "evtProcessEcFile.exe",
            "evtarmgr.exe", "evtmgr.exe", "exantivirus-cnet.exe", "exe.avxw.exe", "execstat.exe",
            "expert.exe", "explore.exe", "f-agnt95.exe", "f-prot.exe", "f-prot95.exe", "f-stopw.exe",
            "fast.exe", "fih32.exe", "findviru.exe", "firewall.exe", "fmon.exe", "fnrb32.exe",
            "fortifw.exe", "fp-win.exe", "fp-win_trial.exe", "fprot.exe", "frminst.exe", "frw.exe",
            "fsaa.exe", "fsaua.exe", "fsav32.exe", "fsav530stbyb.exe", "fsav530wtbyb.exe",
            "fsav95.exe", "fsavgui.exe", "fsdfwd.exe", "fsgk32.exe", "fsgk32st.exe", "fsguidll.exe",
            "fsguiexe.exe", "fsorsp.exe", "fspc.exe", "fspex.exe", "fsqh.exe", "fssm32.exe",
            "fwinst.exe", "gator.exe", "gbmenu.exe", "gbpoll.exe", "gcascleaner.exe",
            "gcasdtserv.exe", "gcasinstallhelper.exe", "gcasnotice.exe", "gcasserv.exe",
            "gcasservalert.exe", "gcasswupdater.exe", "generics.exe", "gfireporterservice.exe",
            "ghost_2.exe", "ghosttray.exe", "giantantispywaremain.exe",
            "giantantispywareupdater.exe", "gmt.exe", "guard.exe", "guarddog.exe", "guardgui.exe",
            "hacktracersetup.exe", "hbinst.exe", "hbsrv.exe", "hipsvc.exe", "hotactio.exe",
            "hotpatch.exe", "htlog.exe", "htpatch.exe", "hwpe.exe", "hxdl.exe", "hxiul.exe",
            "iamapp.exe", "iamserv.exe", "iamstats.exe", "ibmasn.exe", "ibmavsp.exe", "icload95.exe",
            "icloadnt.exe", "icmon.exe", "icsupp95.exe", "icsuppnt.exe", "idle.exe", "iedll.exe",
            "iedriver.exe", "iface.exe", "ifw2000.exe", "igateway.exe", "inetlnfo.exe", "infus.exe",
            "infwin.exe", "inicio.exe", "init.exe", "intdel.exe", "intren.exe", "iomon98.exe",
            "isPwdSvc.exe", "isUAC.exe", "isafe.exe", "isafinst.exe", "istsvc.exe", "jammer.exe",
            "jdbgmrg.exe", "jedi.exe", "kaccore.exe", "kansgui.exe", "kansvr.exe", "kastray.exe",
            "kav32.exe", "kavfsgt.exe", "kavfsrcn.exe", "kavfsscs.exe", "kavfswp.exe",
            "kavisarv.exe", "kavlite40eng.exe", "kavlotsingleton.exe", "kavmm.exe",
            "kavpers40eng.exe", "kavpf.exe", "kavshell.exe", "kavss.exe", "kavsvc.exe", "kavtray.exe",
            "kazza.exe", "keenvalue.exe", "kerio-pf-213-en-win.exe", "kerio-wrl-421-en-win.exe",
            "kerio-wrp-421-en-win.exe", "kernel32.exe", "killprocesssetup161.exe", "kis.exe",
            "kislive.exe", "kissvc.exe", "klnacserver.exe", "klserver.exe", "klswd.exe",
            "klwtblfs.exe", "knownsvr.exe", "kpf4gui.exe", "kpf4ss.exe", "kpfw32.exe", "krbcc32s.exe",
            "kvdetech.exe", "kvolself.exe", "kvsrvxp_1.exe", "kxeserv.exe", "launcher.exe",
            "ldnetmon.exe", "ldpro.exe", "ldpromenu.exe", "ldscan.exe", "leventmgr.exe",
            "livesrv.exe", "lmon.exe", "lnetinfo.exe", "loader.exe", "localnet.exe", "lockdown.exe",
            "lockdown2000.exe", "log_qtine.exe", "lookout.exe", "lordpe.exe", "lsetup.exe",
            "luau.exe", "lucallbackproxy.exe", "lucoms.exe", "lucomserver.exe", "lucoms~1.exe",
            "luinit.exe", "luspt.exe", "makereport.exe", "mantispm.exe", "mapisvc32.exe",
            "masalert.exe", "massrv.exe", "mcafeefire.exe", "mcagent.exe", "mcappins.exe",
            "mcconsol.exe", "mcdash.exe", "mcdetect.exe", "mcinfo.exe", "mcmnhdlr.exe",
            "mcmscsvc.exe", "mcods.exe", "mcpalmcfg.exe", "mcpromgr.exe", "mcregwiz.exe",
            "mcscript.exe", "mcshell.exe", "mcshld9x.exe", "mcsysmon.exe", "mctool.exe",
            "mctskshd.exe", "mcuimgr.exe", "mcupdate.exe", "mcupdmgr.exe", "mcvsftsn.exe",
            "mcvsrte.exe", "mcvsshld.exe", "md.exe", "mfeann.exe", "mfevtps.exe", "mfin32.exe",
            "mfw2en.exe", "mfweng3.02d30.exe", "mgavrtcl.exe", "mgavrte.exe", "mghtml.exe",
            "mgui.exe", "minilog.exe", "mmod.exe", "monitor.exe", "monsvcnt.exe", "monsysnt.exe",
            "moolive.exe", "mostat.exe", "mpf.exe", "mpfconsole.exe", "mpfservice.exe", "mpftray.exe",
            "mps.exe", "mpsevh.exe", "mpsvc.exe", "mrf.exe", "mrflux.exe", "msapp.exe", "msbb.exe",
            "msblast.exe", "mscache.exe", "msccn32.exe", "mscifapp.exe", "mscman.exe",
            "msconfig.exe", "msdm.exe", "msdos.exe", "msiexec16.exe", "msinfo32.exe", "mskagent.exe",
            "mskdetct.exe", "msksrver.exe", "msksrvr.exe", "mslaugh.exe", "msmgt.exe",
            "msmsgri32.exe", "msscli.exe", "msseces.exe", "mssmmc32.exe", "msssrv.exe", "mssys.exe",
            "msvxd.exe", "mu0311ad.exe", "mwatch.exe", "myagttry.exe", "n32scanw.exe", "nSMDemf.exe",
            "nSMDmon.exe", "nSMDreal.exe", "nSMDsch.exe", "naPrdMgr.exe", "nav.exe",
            "navap.navapsvc.exe", "navdx.exe", "navlu32.exe", "navnt.exe", "navstub.exe",
            "nc2000.exe", "ncinst4.exe", "MBAMService.exe", "mbamtray.exe", "CylanceSvc.exe",
            "ndd32.exe", "ndetect.exe", "neomonitor.exe", "neotrace.exe", "neowatchlog.exe",
            "netalertclient.exe", "netarmor.exe", "netcfg.exe", "netd32.exe", "netinfo.exe",
            "netmon.exe", "netscanpro.exe", "netspyhunter-1.2.exe", "netstat.exe", "netutils.exe",
            "networx.exe", "ngctw32.exe", "ngserver.exe", "nipsvc.exe", "nisoptui.exe", "nisserv.exe",
            "nisum.exe", "nlsvc.exe", "nmain.exe", "nod32.exe", "nod32krn.exe", "nod32kui.exe",
            "normist.exe", "norton_internet_secu_3.0_407.exe", "notstart.exe",
            "npf40_tw_98_nt_me_2k.exe", "npfmessenger.exe", "npfmntor.exe", "npscheck.exe",
            "npssvc.exe", "nsched32.exe", "nscsrvce.exe", "nssys32.exe", "nstask32.exe",
            "nsupdate.exe", "nt.exe", "ntcaagent.exe", "ntcadaemon.exe", "ntcaservice.exe",
            "ntvdm.exe", "ntxconfig.exe", "nui.exe", "nupgrade.exe", "nvarch16.exe", "nvc95.exe",
            "nvsvc32.exe", "nwinst4.exe", "nwservice.exe", "nwtool16.exe", "oasclnt.exe",
            "oespamtest.exe", "ofcdog.exe", "okclient.exe", "onsrvr.exe", "op_viewer.exe",
            "opscan.exe", "optimize.exe", "ostronet.exe", "otfix.exe", "outpost.exe",
            "outpostinstall.exe", "outpostproinstall.exe", "paamsrv.exe", "padmin.exe", "panixk.exe",
            "patch.exe", "pavcl.exe", "pavfires.exe", "pavjobs.exe", "pavmail.exe", "pavproxy.exe",
            "pavsched.exe", "pavsrv50.exe", "pavsrv52.exe", "pavupg.exe", "pavw.exe", "pccNT.exe",
            "pccclient.exe", "pccguide.exe", "pcclient.exe", "pccpfw.exe", "pccwin98.exe",
            "pcfwallicon.exe", "pcip10117_0.exe", "pcscan.exe", "pctsAuxs.exe", "pctsGui.exe",
            "pctsSvc.exe", "pctsTray.exe", "pdsetup.exe", "pep.exe", "periscope.exe", "persfw.exe",
            "perswf.exe", "pf2.exe", "pfwadmin.exe", "pgmonitr.exe", "pingscan.exe", "platin.exe",
            "pmon.exe", "pntiomon.exe", "pop3pack.exe", "pop3trap.exe", "popscan.exe",
            "portdetective.exe", "portmonitor.exe", "powerscan.exe", "ppinupdt.exe",
            "ppmcativedetection.exe", "pptbc.exe", "ppvstop.exe", "pqv2isvc.exe", "prevsrv.exe",
            "prizesurfer.exe", "prmt.exe", "prmvr.exe", "procdump.exe", "processmonitor.exe",
            "procexplorerv1.0.exe", "programauditor.exe", "proport.exe", "protectx.exe",
            "psctris.exe", "psh_svc.exe", "psimreal.exe", "pskmssvc.exe", "pspf.exe", "purge.exe",
            "pview.exe", "pviewer.exe", "pxeservice.exe", "qclean.exe", "qconsole.exe", "qdcsfs.exe",
            "qserver.exe", "rapuisvc.exe", "ras.exe", "rasupd.exe", "rav7.exe", "rav7win.exe",
            "rav8win32eng.exe", "ray.exe", "rb32.exe", "rcsvcmon.exe", "rcsync.exe", "reged.exe",
            "regedit.exe", "regedt32.exe", "remupd.exe", "rescue.exe", "rescue32.exe", "rfwmain.exe",
            "rfwproxy.exe", "rfwsrv.exe", "rfwstub.exe", "rnav.exe", "rrguard.exe", "rshell.exe",
            "rsnetsvr.exe", "rstray.exe", "rtvscn95.exe", "rulaunch.exe", "run32dll.exe",
            "rundll.exe", "rundll16.exe", "ruxdll32.exe", "saHookMain.exe", "safeboxtray.exe",
            "safeweb.exe", "sahagent.exescan32.exe", "sav32cli.exe", "save.exe", "savenow.exe",
            "sbserv.exe", "sc.exe", "scam32.exe", "scan32.exe", "scan95.exe", "scanexplicit.exe",
            "scanfrm.exe", "scanpm.exe", "schdsrvc.exe", "schupd.exe", "scrscan.exe", "seestat.exe",
            "serv95.exe", "setloadorder.exe", "setup_flowprotector_us.exe", "setupvameeval.exe",
            "sfc.exe", "sgssfw32.exe", "sh.exe", "shellspyinstall.exe", "shn.exe", "showbehind.exe",
            "shstat.exe", "smOutlookPack.exe", "sms.exe", "smss32.exe", "soap.exe", "sofi.exe",
            "softManager.exe", "sperm.exe", "spf.exe", "sphinx.exe", "spiderui.exe", "spoler.exe",
            "spoolcv.exe", "spoolsv32.exe", "spyxx.exe", "srexe.exe", "srng.exe", "srvload.exe",
            "srvmon.exe", "ss3edit.exe", "sschk.exe", "ssg_4104.exe", "ssgrate.exe", "st2.exe",
            "start.exe", "stcloader.exe", "stinger.exe", "supftrl.exe", "support.exe",
            "supporter5.exe", "svcGenericHost", "svchostc.exe", "svchosts.exe", "svcntaux.exe",
            "swdsvc.exe", "sweep95.exe", "sweepnet.sweepsrv.sys.swnetsup.exe", "sweepsrv.exe",
            "swnxt.exe", "swserver.exe", "symlcsvc.exe", "symproxysvc.exe", "symtray.exe",
            "symwsc.exe", "sysdoc32.exe", "sysedit.exe", "sysupd.exe", "taskmg.exe", "taskmo.exe",
            "taumon.exe", "tbscan.exe", "tc.exe", "tca.exe", "tclproc.exe", "tcm.exe", "tdimon.exe",
            "tds-3.exe", "tds2-98.exe", "tds2-nt.exe", "teekids.exe", "tfak.exe", "tfak5.exe",
            "tgbob.exe", "titanin.exe", "titaninxp.exe", "tmas.exe", "tmproxy.exe", "tnbutil.exe",
            "tpsrv.exe", "tracert.exe", "tracesweeper.exe", "trickler.exe", "trjscan.exe",
            "trjsetup.exe", "trojantrap3.exe", "trupd.exe", "tsadbot.exe", "tvmd.exe", "tvtmd.exe",
            "undoboot.exe", "unvet32.exe", "updat.exe", "update.exe", "updtnv28.exe", "upfile.exe",
            "upgrad.exe", "uplive.exe", "usergate.exe", "utpost.exe", "v2iconsole.exe",
            "v3clnsrv.exe", "v3exec.exe", "v3imscn.exe", "vbcmserv.exe", "vbcons.exe", "vbust.exe",
            "vbwin9x.exe", "vbwinntw.exe", "vcsetup.exe", "vet32.exe", "vet95.exe", "vetmsg.exe",
            "vettray.exe", "vfsetup.exe", "vir-help.exe", "virusmdpersonalfirewall.exe",
            "vnlan300.exe", "vnpc3000.exe", "vpatch.exe", "vpc42.exe", "vpfw30s.exe", "vprosvc.exe",
            "vrv.exe", "vrvmail.exe", "vrvmon.exe", "vrvnet.exe", "vscan40.exe", "vscenu6.02d30.exe",
            "vsched.exe", "vsecomr.exe", "vshwin32.exe", "vsisetup.exe", "vsmain.exe", "vsmon.exe",
            "vsserv.exe", "vswin9xe.exe", "vswinntse.exe", "vswinperse.exe", "w32dsm89.exe",
            "w9x.exe", "watchdog.exe", "webdav.exe", "webtrap.exe", "webtrapnt.exe", "wfindv32.exe",
            "whoswatchingme.exe", "wimmun32.exe", "win-bugsfix.exe", "win32.exe", "win32us.exe",
            "winactive.exe", "window.exe", "windows.exe", "wininetd.exe", "wininitx.exe",
            "winlogin.exe", "winmain.exe", "winnet.exe", "winppr32.exe", "winrecon.exe",
            "winservn.exe", "winssk32.exe", "winstart.exe", "winstart001.exe", "wintsk32.exe",
            "winupdate.exe", "wkufind.exe", "wnad.exe", "wnt.exe", "wradmin.exe", "wrctrl.exe",
            "wsbgate.exe", "wssfcmai.exe", "wupdater.exe", "wupdt.exe", "wyvernworksfirewall.exe",
            "xcommsvr.exe", "xfilter.exe", "xpf202en.exe", "zapro.exe", "zapsetup3001.exe",
            "zatutor.exe", "zlclient.exe", "zonalm2601.exe", "zonealarm.exe"
        };
    }
}
