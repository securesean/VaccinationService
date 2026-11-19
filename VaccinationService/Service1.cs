using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Data;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using System.Text;
using System.Threading.Tasks;
using System.Timers;
using System.Management;

// ToDo: Implement IPC: https://docs.microsoft.com/en-us/windows/uwp/communication/interprocess-communication
// ToDo: Make toast notifcations when process dies
// ToDo: Make toast notifcations when process server dies
// ToDo: Is it possible to find out which process is doing the killing?

// To Install:
// sc.exe create vac binpath= C:\Users\seanp\source\repos\VaccinationService\GoatExe\bin\Release\GoatExe.exe
// sc.exe start vac

// To Install:
// 

namespace VaccinationService
{
    public partial class VaccineController : ServiceBase
    {
        public VaccineController()
        {
            InitializeComponent();
        }


        
        List<string> fileList = new List<string> { 
            @"C:\INTERNAL\__empty" ,
            @"C:\a\b\c\d.txt" ,
        }; // From https://twitter.com/Hexacorn/status/1397995975629737985 
        List<string> processFileList = new List<string> { "Wireshark.exe", "ollydbg.exe", "dumpcap.exe", };//"idag.exe", "SecurityHealthSystray.exe", "SecurityHealthService.exe", "Tanium.exe", "360RP.exe", "360SD.exe", "360Safe.exe", "360leakfixer.exe", "360rp.exe", "360safe.exe", "360sd.exe", "360tray.exe", "AAWTray.exe", "ACAAS.exe", "ACAEGMgr.exe", "ACAIS.exe", "AClntUsr.EXE", "ALERT.EXE", "ALERTSVC.EXE", "ALMon.exe", "ALUNotify.exe", "ALUpdate.exe", "ALsvc.exe", "AVENGINE.exe", "AVGCHSVX.EXE", "AVGCSRVX.EXE", "AVGIDSAgent.exe", "AVGIDSMonitor.exe", "AVGIDSUI.exe", "AVGIDSWatcher.exe", "AVGNSX.EXE", "AVKProxy.exe", "AVKService.exe", "AVKTray.exe", "AVKWCtl.exe", "AVP.EXE", "AVP.exe", "AVPDTAgt.exe", "AcctMgr.exe", "Ad-Aware.exe", "Ad-Aware2007.exe", "AddressExport.exe", "AdminServer.exe", "Administrator.exe", "AeXAgentUIHost.exe", "AeXNSAgent.exe", "AeXNSRcvSvc.exe", "AlertSvc.exe", "AlogServ.exe", "AluSchedulerSvc.exe", "AnVir.exe", "AppSvc32.exe", "AtrsHost.exe", "Auth8021x.exe", "AvastSvc.exe", "AvastUI.exe", "Avconsol.exe", "AvpM.exe", "Avsynmgr.exe", "Avtask.exe", "BLACKD.exe", "BWMeterConSvc.exe", "CAAntiSpyware.exe", "CALogDump.exe", "CAPPActiveProtection.exe", "CAPPActiveProtection.exe", "CB.exe", "CCAP.EXE", "CCenter.exe", "CClaw.exe", "CLPS.exe", "CLPSLA.exe", "CLPSLS.exe", "CNTAoSMgr.exe", "CPntSrv.exe", "CTDataLoad.exe", "CertificationManagerServiceNT.exe", "ClShield.exe", "ClamTray.exe", "ClamWin.exe", "Console.exe", "CylanceUI.exe", "DAO_Log.exe", "DLService.exe", "DLTray.EXE", "DLTray.exe", "DRWAGNTD.EXE", "DRWAGNUI.EXE", "DRWEB32W.EXE", "DRWEBSCD.EXE", "DRWEBUPW.EXE", "DRWINST.EXE", "DSMain.exe", "DWHWizrd.exe", "DefWatch.exe", "DolphinCharge.exe", "EHttpSrv.exe", "EMET_Agent.exe", "EMET_Service.exe", "EMLPROUI.exe", "EMLPROXY.exe", "EMLibUpdateAgentNT.exe", "ETConsole3.exe", "ETCorrel.exe", "ETLogAnalyzer.exe", "ETReporter.exe", "ETRssFeeds.exe", "EUQMonitor.exe", "EndPointSecurity.exe", "EngineServer.exe", "EntityMain.exe", "EtScheduler.exe", "EtwControlPanel.exe", "EventParser.exe", "FAMEH32.exe", "FCDBLog.exe", "FCH32.exe", "FPAVServer.exe", "FProtTray.exe", "FSCUIF.exe", "FSHDLL32.exe", "FSM32.exe", "FSMA32.exe", "FSMB32.exe", "FWCfg.exe", "FireSvc.exe", "FireTray.exe", "FirewallGUI.exe", "ForceField.exe", "FortiProxy.exe", "FortiTray.exe", "FortiWF.exe", "FrameworkService.exe", "FreeProxy.exe", "GDFirewallTray.exe", "GDFwSvc.exe", "HWAPI.exe", "ISNTSysMonitor.exe", "ISSVC.exe", "ISWMGR.exe", "ITMRTSVC.exe", "ITMRT_SupportDiagnostics.exe", "ITMRT_TRACE.exe", "IcePack.exe", "IdsInst.exe", "InoNmSrv.exe", "InoRT.exe", "InoRpc.exe", "InoTask.exe", "InoWeb.exe", "IsntSmtp.exe", "KABackReport.exe", "KANMCMain.exe", "KAVFS.EXE", "KAVStart.exe", "KLNAGENT.EXE", "KMailMon.exe", "KNUpdateMain.exe", "KPFWSvc.exe", "KSWebShield.exe", "KVMonXP.exe", "KVMonXP_2.exe", "KVSrvXP.exe", "KWSProd.exe", "KWatch.exe", "KavAdapterExe.exe", "KeyPass.exe", "KvXP.exe", "LUALL.EXE", "LWDMServer.exe", "LockApp.exe", "LockAppHost.exe", "LogGetor.exe", "MCSHIELD.EXE", "MCUI32.exe", "MSASCui.exe", "ManagementAgentNT.exe", "McAfeeDataBackup.exe", "McEPOC.exe", "McEPOCfg.exe", "McNASvc.exe", "McProxy.exe", "McScript_InUse.exe", "McWCE.exe", "McWCECfg.exe", "Mcshield.exe", "Mctray.exe", "MgntSvc.exe", "MpCmdRun.exe", "MpfAgent.exe", "MpfSrv.exe", "MsMpEng.exe", "NAIlgpip.exe", "NAVAPSVC.EXE", "NAVAPW32.EXE", "NCDaemon.exe", "NIP.exe", "NJeeves.exe", "NLClient.exe", "NMAGENT.EXE", "NOD32view.exe", "NPFMSG.exe", "NPROTECT.EXE", "NRMENCTB.exe", "NSMdtr.exe", "NTRtScan.exe", "NVCOAS.exe", "NVCSched.exe", "NavShcom.exe", "Navapsvc.exe", "NaveCtrl.exe", "NaveLog.exe", "NaveSP.exe", "Navw32.exe", "Navwnt.exe", "Nip.exe", "Njeeves.exe", "Npfmsg2.exe", "Npfsvice.exe", "NscTop.exe", "Nvcoas.exe", "Nvcsched.exe", "Nymse.exe", "OLFSNT40.EXE", "OMSLogManager.exe", "ONLINENT.exe", "ONLNSVC.exe", "OfcPfwSvc.exe", "PASystemTray.exe", "PAVFNSVR.exe", "PAVSRV51.exe", "PNmSrv.exe", "POPROXY.EXE", "POProxy.exe", "PPClean.exe", "PPCtlPriv.exe", "PQIBrowser.exe", "PSHost.exe", "PSIMSVC.EXE", "PXEMTFTP.exe", "PadFSvr.exe", "Pagent.exe", "Pagentwd.exe", "PavBckPT.exe", "PavFnSvr.exe", "PavPrSrv.exe", "PavProt.exe", "PavReport.exe", "Pavkre.exe", "PcCtlCom.exe", "PcScnSrv.exe", "PccNTMon.exe", "PccNTUpd.exe", "PpPpWallRun.exe", "PrintDevice.exe", "ProUtil.exe", "PsCtrlS.exe", "PsImSvc.exe", "PwdFiltHelp.exe", "Qoeloader.exe", "RAVMOND.exe", "RAVXP.exe", "RNReport.exe", "RPCServ.exe", "RSSensor.exe", "RTVscan.exe", "RapApp.exe", "Rav.exe", "RavAlert.exe", "RavMon.exe", "RavMonD.exe", "RavService.exe", "RavStub.exe", "RavTask.exe", "RavTray.exe", "RavUpdate.exe", "RavXP.exe", "RealMon.exe", "RedirSvc.exe", "RegMech.exe", "ReporterSvc.exe", "RouterNT.exe", "Rtvscan.exe", "SAFeService.exe", "SAService.exe", "SAVAdminService.exe", "SAVFMSESp.exe", "SAVMain.exe", "SAVScan.exe", "SCANMSG.exe", "SCANWSCS.exe", "SCFManager.exe", "SCFService.exe", "SCFTray.exe", "SDTrayApp.exe", "SEVINST.EXE", "SMEX_ActiveUpdate.exe", "SMEX_Master.exe", "SMEX_RemoteConf.exe", "SMEX_SystemWatch.exe", "SMSECtrl.exe", "SMSELog.exe", "SMSESJM.exe", "SMSESp.exe", "SMSESrv.exe", "SMSETask.exe", "SMSEUI.exe", "SNAC.EXE", "SNAC.exe", "SNDMon.exe", "SNDSrvc.exe", "SPBBCSvc.exe", "SPIDERML.EXE", "SPIDERNT.EXE", "SSM.exe", "SSScheduler.exe", "SVCharge.exe", "SVDealer.exe", "SVFrame.exe", "SVTray.exe", "SWNETSUP.EXE", "SavRoam.exe", "SavService.exe", "SavUI.exe", "ScanMailOutLook.exe", "SeAnalyzerTool.exe", "SemSvc.exe", "SescLU.exe", "SetupGUIMngr.exe", "SiteAdv.exe", "Smc.exe", "SmcGui.exe", "SnHwSrv.exe", "SnICheckAdm.exe", "SnIcon.exe", "SnSrv.exe", "SnicheckSrv.exe", "SpIDerAgent.exe", "SpntSvc.exe", "SpyEmergency.exe", "SpyEmergencySrv.exe", "StOPP.exe", "StWatchDog.exe", "SymCorpUI.exe", "SymSPort.exe", "TBMon.exe", "TFGui.exe", "TFService.exe", "TFTray.exe", "TFun.exe", "TIASPN~1.EXE", "TSAnSrf.exe", "TSAtiSy.exe", "TScutyNT.exe", "TSmpNT.exe", "TmListen.exe", "TmPfw.exe", "Tmntsrv.exe", "Traflnsp.exe", "TrapTrackerMgr.exe", "UPSCHD.exe", "UcService.exe", "UdaterUI.exe", "UmxAgent.exe", "UmxCfg.exe", "UmxFwHlp.exe", "UmxPol.exe", "Up2date.exe", "UpdaterUI.exe", "UrlLstCk.exe", "UserActivity.exe", "UserAnalysis.exe", "UsrPrmpt.exe", "V3Medic.exe", "V3Svc.exe", "VPC32.exe", "VPDN_LU.exe", "VPTray.exe", "VSStat.exe", "VsStat.exe", "VsTskMgr.exe", "WEBPROXY.EXE", "WFXCTL32.EXE", "WFXMOD32.EXE", "WFXSNT40.EXE", "WebProxy.exe", "WebScanX.exe", "WinRoute.exe", "WrSpySetup.exe", "ZLH.exe", "Zanda.exe", "ZhuDongFangYu.exe", "Zlh.exe", "_avp32.exe", "_avpcc.exe", "_avpm.exe", "aAvgApi.exe", "aawservice.exe", "acaif.exe", "acctmgr.exe", "ackwin32.exe", "aclient.exe", "adaware.exe", "advxdwin.exe", "aexnsagent.exe", "aexsvc.exe", "aexswdusr.exe", "aflogvw.exe", "afwServ.exe", "agentsvr.exe", "agentw.exe", "ahnrpt.exe", "ahnsd.exe", "ahnsdsv.exe", "alertsvc.exe", "alevir.exe", "alogserv.exe", "alsvc.exe", "alunotify.exe", "aluschedulersvc.exe", "amon9x.exe", "amswmagt.exe", "anti-trojan.exe", "antiarp.exe", "antivirus.exe", "ants.exe", "aphost.exe", "apimonitor.exe", "aplica32.exe", "aps.exe", "apvxdwin.exe", "arr.exe", "ashAvast.exe", "ashBug.exe", "ashChest.exe", "ashCmd.exe", "ashDisp.exe", "ashEnhcd.exe", "ashLogV.exe", "ashMaiSv.exe", "ashPopWz.exe", "ashQuick.exe", "ashServ.exe", "ashSimp2.exe", "ashSimpl.exe", "ashSkPcc.exe", "ashSkPck.exe", "ashUpd.exe", "ashWebSv.exe", "ashdisp.exe", "ashmaisv.exe", "ashserv.exe", "ashwebsv.exe", "asupport.exe", "aswDisp.exe", "aswRegSvr.exe", "aswServ.exe", "aswUpdSv.exe", "aswUpdsv.exe", "aswWebSv.exe", "aswupdsv.exe", "atcon.exe", "atguard.exe", "atro55en.exe", "atupdater.exe", "atwatch.exe", "atwsctsk.exe", "au.exe", "aupdate.exe", "aupdrun.exe", "aus.exe", "auto-protect.nav80try.exe", "autodown.exe", "autotrace.exe", "autoup.exe", "autoupdate.exe", "avEngine.exe", "avadmin.exe", "avcenter.exe", "avconfig.exe", "avconsol.exe", "ave32.exe", "avengine.exe", "avesvc.exe", "avfwsvc.exe", "avgam.exe", "avgamsvr.exe", "avgas.exe", "avgcc.exe", "avgcc32.exe", "avgcsrvx.exe", "avgctrl.exe", "avgdiag.exe", "avgemc.exe", "avgfws8.exe", "avgfws9.exe", "avgfwsrv.exe", "avginet.exe", "avgmsvr.exe", "avgnsx.exe", "avgnt.exe", "avgregcl.exe", "avgrssvc.exe", "avgrsx.exe", "avgscanx.exe", "avgserv.exe", "avgserv9.exe", "avgsystx.exe", "avgtray.exe", "avguard.exe", "avgui.exe", "avgupd.exe", "avgupdln.exe", "avgupsvc.exe", "avgvv.exe", "avgw.exe", "avgwb.exe", "avgwdsvc.exe", "avgwizfw.exe", "avkpop.exe", "avkserv.exe", "avkservice.exe", "avkwctl9.exe", "avltmain.exe", "avmailc.exe", "avmcdlg.exe", "avnotify.exe", "avnt.exe", "avp.exe", "avp32.exe", "avpcc.exe", "avpdos32.exe", "avpexec.exe", "avpm.exe", "avpncc.exe", "avps.exe", "avptc32.exe", "avpupd.exe", "avscan.exe", "avsched32.exe", "avserver.exe", "avshadow.exe", "avsynmgr.exe", "avwebgrd.exe", "avwin.exe", "avwin95.exe", "avwinnt.exe", "avwupd.exe", "avwupd32.exe", "avwupsrv.exe", "avxmonitor9x.exe", "avxmonitornt.exe", "avxquar.exe", "backweb.exe", "bargains.exe", "basfipm.exe", "bd_professional.exe", "bdagent.exe", "bdc.exe", "bdlite.exe", "bdmcon.exe", "bdss.exe", "bdsubmit.exe", "beagle.exe", "belt.exe", "bidef.exe", "bidserver.exe", "bipcp.exe", "bipcpevalsetup.exe", "bisp.exe", "blackd.exe", "blackice.exe", "blink.exe", "blss.exe", "bmrt.exe", "bootconf.exe", "bootwarn.exe", "borg2.exe", "bpc.exe", "bpk.exe", "brasil.exe", "bs120.exe", "bundle.exe", "bvt.exe", "bwgo0000.exe", "ca.exe", "caav.exe", "caavcmdscan.exe", "caavguiscan.exe", "caf.exe", "cafw.exe", "caissdt.exe", "capfaem.exe", "capfasem.exe", "capfsem.exe", "capmuamagt.exe", "casc.exe", "casecuritycenter.exe", "caunst.exe", "cavrep.exe", "cavrid.exe", "cavscan.exe", "cavtray.exe", "ccEvtMgr.exe", "ccLgView.exe", "ccProxy.exe", "ccSetMgr.exe", "ccSetmgr.exe", "ccSvcHst.exe", "ccap.exe", "ccapp.exe", "ccevtmgr.exe", "cclaw.exe", "ccnfagent.exe", "ccprovsp.exe", "ccproxy.exe", "ccpxysvc.exe", "ccschedulersvc.exe", "ccsetmgr.exe", "ccsmagtd.exe", "ccsvchst.exe", "ccsystemreport.exe", "cctray.exe", "ccupdate.exe", "cdp.exe", "cfd.exe", "cfftplugin.exe", "cfgwiz.exe", "cfiadmin.exe", "cfiaudit.exe", "cfinet.exe", "cfinet32.exe", "cfnotsrvd.exe", "cfp.exe", "cfpconfg.exe", "cfpconfig.exe", "cfplogvw.exe", "cfpsbmit.exe", "cfpupdat.exe", "cfsmsmd.exe", "checkup.exe", "cka.exe", "clamscan.exe", "claw95.exe", "claw95cf.exe", "clean.exe", "cleaner.exe", "cleaner3.exe", "cleanpc.exe", "cleanup.exe", "click.exe", "cmdagent.exe", "cmdinstall.exe", "cmesys.exe", "cmgrdian.exe", "cmon016.exe", "comHost.exe", "connectionmonitor.exe", "control_panel.exe", "cpd.exe", "cpdclnt.exe", "cpf.exe", "cpf9x206.exe", "cpfnt206.exe", "crashrep.exe", "csacontrol.exe", "csinject.exe", "csinsm32.exe", "csinsmnt.exe", "csrss_tc.exe", "ctrl.exe", "cv.exe", "cwnb181.exe", "cwntdwmo.exe", "cz.exe", "datemanager.exe", "dbserv.exe", "dbsrv9.exe", "dcomx.exe", "defalert.exe", "defscangui.exe", "defwatch.exe", "deloeminfs.exe", "deputy.exe", "diskmon.exe", "divx.exe", "djsnetcn.exe", "dllcache.exe", "dllreg.exe", "doors.exe", "doscan.exe", "dpf.exe", "dpfsetup.exe", "dpps2.exe", "drwagntd.exe", "drwatson.exe", "drweb.exe", "drweb32.exe", "drweb32w.exe", "drweb386.exe", "drwebcgp.exe", "drwebcom.exe", "drwebdc.exe", "drwebmng.exe", "drwebscd.exe", "drwebupw.exe", "drwebwcl.exe", "drwebwin.exe", "drwupgrade.exe", "dsmain.exe", "dssagent.exe", "dvp95.exe", "dvp95_0.exe", "dwengine.exe", "dwhwizrd.exe", "dwwin.exe", "ecengine.exe", "edisk.exe", "efpeadm.exe", "egui.exe", "ekrn.exe", "elogsvc.exe", "emet_agent.exe", "emet_service.exe", "emsw.exe", "engineserver.exe", "ent.exe", "era.exe", "esafe.exe", "escanhnt.exe", "escanv95.exe", "esecagntservice.exe", "esecservice.exe", "esmagent.exe", "espwatch.exe", "etagent.exe", "ethereal.exe", "etrustcipe.exe", "evpn.exe", "evtProcessEcFile.exe", "evtarmgr.exe", "evtmgr.exe", "exantivirus-cnet.exe", "exe.avxw.exe", "execstat.exe", "expert.exe", "explore.exe", "f-agnt95.exe", "f-prot.exe", "f-prot95.exe", "f-stopw.exe", "fameh32.exe", "fast.exe", "fch32.exe", "fih32.exe", "findviru.exe", "firesvc.exe", "firetray.exe", "firewall.exe", "fmon.exe", "fnrb32.exe", "fortifw.exe", "fp-win.exe", "fp-win_trial.exe", "fprot.exe", "frameworkservice.exe", "frminst.exe", "frw.exe", "fsaa.exe", "fsaua.exe", "fsav.exe", "fsav32.exe", "fsav530stbyb.exe", "fsav530wtbyb.exe", "fsav95.exe", "fsavgui.exe", "fscuif.exe", "fsdfwd.exe", "fsgk32.exe", "fsgk32st.exe", "fsguidll.exe", "fsguiexe.exe", "fshdll32.exe", "fsm32.exe", "fsma32.exe", "fsmb32.exe", "fsorsp.exe", "fspc.exe", "fspex.exe", "fsqh.exe", "fssm32.exe", "fwinst.exe", "gator.exe", "gbmenu.exe", "gbpoll.exe", "gcascleaner.exe", "gcasdtserv.exe", "gcasinstallhelper.exe", "gcasnotice.exe", "gcasserv.exe", "gcasservalert.exe", "gcasswupdater.exe", "generics.exe", "gfireporterservice.exe", "ghost_2.exe", "ghosttray.exe", "giantantispywaremain.exe", "giantantispywareupdater.exe", "gmt.exe", "guard.exe", "guarddog.exe", "guardgui.exe", "hacktracersetup.exe", "hbinst.exe", "hbsrv.exe", "hipsvc.exe", "hotactio.exe", "hotpatch.exe", "htlog.exe", "htpatch.exe", "hwpe.exe", "hxdl.exe", "hxiul.exe", "iamapp.exe", "iamserv.exe", "iamstats.exe", "ibmasn.exe", "ibmavsp.exe", "icepack.exe", "icload95.exe", "icloadnt.exe", "icmon.exe", "icsupp95.exe", "icsuppnt.exe", "idle.exe", "iedll.exe", "iedriver.exe", "iface.exe", "ifw2000.exe", "igateway.exe", "inetlnfo.exe", "infus.exe", "infwin.exe", "inicio.exe", "init.exe", "inonmsrv.exe", "inorpc.exe", "inort.exe", "inotask.exe", "intdel.exe", "intren.exe", "iomon98.exe", "isPwdSvc.exe", "isUAC.exe", "isafe.exe", "isafinst.exe", "issvc.exe", "istsvc.exe", "jammer.exe", "jdbgmrg.exe", "jedi.exe", "kaccore.exe", "kansgui.exe", "kansvr.exe", "kastray.exe", "kav.exe", "kav32.exe", "kavfs.exe", "kavfsgt.exe", "kavfsrcn.exe", "kavfsscs.exe", "kavfswp.exe", "kavisarv.exe", "kavlite40eng.exe", "kavlotsingleton.exe", "kavmm.exe", "kavpers40eng.exe", "kavpf.exe", "kavshell.exe", "kavss.exe", "kavstart.exe", "kavsvc.exe", "kavtray.exe", "kazza.exe", "keenvalue.exe", "kerio-pf-213-en-win.exe", "kerio-wrl-421-en-win.exe", "kerio-wrp-421-en-win.exe", "kernel32.exe", "killprocesssetup161.exe", "kis.exe", "kislive.exe", "kissvc.exe", "klnacserver.exe", "klnagent.exe", "klserver.exe", "klswd.exe", "klwtblfs.exe", "kmailmon.exe", "knownsvr.exe", "kpf4gui.exe", "kpf4ss.exe", "kpfw32.exe", "kpfwsvc.exe", "krbcc32s.exe", "kvdetech.exe", "kvolself.exe", "kvsrvxp.exe", "kvsrvxp_1.exe", "kwatch.exe", "kwsprod.exe", "kxeserv.exe", "launcher.exe", "ldnetmon.exe", "ldpro.exe", "ldpromenu.exe", "ldscan.exe", "leventmgr.exe", "livesrv.exe", "lmon.exe", "lnetinfo.exe", "loader.exe", "localnet.exe", "lockdown.exe", "lockdown2000.exe", "log_qtine.exe", "lookout.exe", "lordpe.exe", "lsetup.exe", "luall.exe", "luau.exe", "lucallbackproxy.exe", "lucoms.exe", "lucomserver.exe", "lucoms~1.exe", "luinit.exe", "luspt.exe", "makereport.exe", "mantispm.exe", "mapisvc32.exe", "masalert.exe", "massrv.exe", "mcafeefire.exe", "mcagent.exe", "mcappins.exe", "mcconsol.exe", "mcdash.exe", "mcdetect.exe", "mcepoc.exe", "mcepocfg.exe", "mcinfo.exe", "mcmnhdlr.exe", "mcmscsvc.exe", "mcods.exe", "mcpalmcfg.exe", "mcpromgr.exe", "mcregwiz.exe", "mcscript.exe", "mcscript_inuse.exe", "mcshell.exe", "mcshield.exe", "mcshld9x.exe", "mcsysmon.exe", "mctool.exe", "mctray.exe", "mctskshd.exe", "mcuimgr.exe", "mcupdate.exe", "mcupdmgr.exe", "mcvsftsn.exe", "mcvsrte.exe", "mcvsshld.exe", "mcwce.exe", "mcwcecfg.exe", "md.exe", "mfeann.exe", "mfevtps.exe", "mfin32.exe", "mfw2en.exe", "mfweng3.02d30.exe", "mgavrtcl.exe", "mgavrte.exe", "mghtml.exe", "mgui.exe", "minilog.exe", "mmod.exe", "monitor.exe", "monsvcnt.exe", "monsysnt.exe", "moolive.exe", "mostat.exe", "mpcmdrun.exe", "mpf.exe", "mpfagent.exe", "mpfconsole.exe", "mpfservice.exe", "mpftray.exe", "mps.exe", "mpsevh.exe", "mpsvc.exe", "mrf.exe", "mrflux.exe", "msapp.exe", "msascui.exe", "msbb.exe", "msblast.exe", "mscache.exe", "msccn32.exe", "mscifapp.exe", "mscman.exe", "msconfig.exe", "msdm.exe", "msdos.exe", "msiexec16.exe", "mskagent.exe", "mskdetct.exe", "msksrver.exe", "msksrvr.exe", "mslaugh.exe", "msmgt.exe", "msmpeng.exe", "msmsgri32.exe", "msscli.exe", "msseces.exe", "mssmmc32.exe", "msssrv.exe", "mssys.exe", "msvxd.exe", "mu0311ad.exe", "mwatch.exe", "myagttry.exe", "n32scanw.exe", "nSMDemf.exe", "nSMDmon.exe", "nSMDreal.exe", "nSMDsch.exe", "naPrdMgr.exe", "nav.exe", "navap.navapsvc.exe", "navapsvc.exe", "navapw32.exe", "navdx.exe", "navlu32.exe", "navnt.exe", "navstub.exe", "navw32.exe", "navwnt.exe", "nc2000.exe", "ncinst4.exe", "MSASCuiL.exe", "CylanceSvc.exe", "ndd32.exe", "ndetect.exe", "neomonitor.exe", "neotrace.exe", "neowatchlog.exe", "netalertclient.exe", "netarmor.exe", "netcfg.exe", "netd32.exe", "netinfo.exe", "netmon.exe", "netscanpro.exe", "netspyhunter-1.2.exe", "netstat.exe", "netutils.exe", "networx.exe", "ngctw32.exe", "ngserver.exe", "nip.exe", "nipsvc.exe", "nisoptui.exe", "nisserv.exe", "nisum.exe", "njeeves.exe", "nlsvc.exe", "nmain.exe", "nod32.exe", "nod32krn.exe", "nod32kui.exe", "normist.exe", "norton_internet_secu_3.0_407.exe", "notstart.exe", "npf40_tw_98_nt_me_2k.exe", "npfmessenger.exe", "npfmntor.exe", "npfmsg.exe", "nprotect.exe", "npscheck.exe", "npssvc.exe", "nrmenctb.exe", "nsched32.exe", "nscsrvce.exe", "nsctop.exe", "nsmdtr.exe", "nssys32.exe", "nstask32.exe", "nsupdate.exe", "nt.exe", "ntcaagent.exe", "ntcadaemon.exe", "ntcaservice.exe", "ntrtscan.exe", "ntvdm.exe", "ntxconfig.exe", "nui.exe", "nupgrade.exe", "nvarch16.exe", "nvc95.exe", "nvcoas.exe", "nvcsched.exe", "nvsvc32.exe", "nwinst4.exe", "nwservice.exe", "nwtool16.exe", "nymse.exe", "oasclnt.exe", "oespamtest.exe", "ofcdog.exe", "ofcpfwsvc.exe", "okclient.exe", "olfsnt40.exe", "onsrvr.exe", "op_viewer.exe", "opscan.exe", "optimize.exe", "ostronet.exe", "otfix.exe", "outpostinstall.exe", "outpostproinstall.exe", "paamsrv.exe", "padmin.exe", "pagent.exe", "pagentwd.exe", "panixk.exe", "patch.exe", "pavbckpt.exe", "pavcl.exe", "pavfires.exe", "pavfnsvr.exe", "pavjobs.exe", "pavkre.exe", "pavmail.exe", "pavprot.exe", "pavproxy.exe", "pavprsrv.exe", "pavsched.exe", "pavsrv50.exe", "pavsrv51.exe", "pavsrv52.exe", "pavupg.exe", "pavw.exe", "pccNT.exe", "pccclient.exe", "pccguide.exe", "pcclient.exe", "pccnt.exe", "pccntmon.exe", "pccntupd.exe", "pccpfw.exe", "pcctlcom.exe", "pccwin98.exe", "pcfwallicon.exe", "pcip10117_0.exe", "pcscan.exe", "pctsAuxs.exe", "pctsGui.exe", "pctsSvc.exe", "pctsTray.exe", "pdsetup.exe", "pep.exe", "periscope.exe", "persfw.exe", "perswf.exe", "pf2.exe", "pfwadmin.exe", "pgmonitr.exe", "pingscan.exe", "platin.exe", "pmon.exe", "pnmsrv.exe", "pntiomon.exe", "pop3pack.exe", "pop3trap.exe", "poproxy.exe", "popscan.exe", "portdetective.exe", "portmonitor.exe", "powerscan.exe", "ppinupdt.exe", "ppmcativedetection.exe", "pptbc.exe", "ppvstop.exe", "pqibrowser.exe", "pqv2isvc.exe", "prevsrv.exe", "prizesurfer.exe", "prmt.exe", "prmvr.exe", "programauditor.exe", "proport.exe", "protectx.exe", "psctris.exe", "psh_svc.exe", "psimreal.exe", "psimsvc.exe", "pskmssvc.exe", "pspf.exe", "purge.exe", "pview.exe", "pviewer.exe", "pxemtftp.exe", "pxeservice.exe", "qclean.exe", "qconsole.exe", "qdcsfs.exe", "qoeloader.exe", "qserver.exe", "rapapp.exe", "rapuisvc.exe", "ras.exe", "rasupd.exe", "rav7.exe", "rav7win.exe", "rav8win32eng.exe", "ravmon.exe", "ravmond.exe", "ravstub.exe", "ravxp.exe", "ray.exe", "rb32.exe", "rcsvcmon.exe", "rcsync.exe","reged.exe", "remupd.exe", "reportsvc.exe", "rescue.exe", "rescue32.exe", "rfwmain.exe", "rfwproxy.exe", "rfwsrv.exe", "rfwstub.exe", "rnav.exe", "rrguard.exe", "rshell.exe", "rsnetsvr.exe", "rstray.exe", "rtvscan.exe", "rtvscn95.exe", "rulaunch.exe", "saHookMain.exe", "safeboxtray.exe", "safeweb.exe", "sahagent.exescan32.exe", "sav32cli.exe", "save.exe", "savenow.exe", "savroam.exe", "savscan.exe", "savservice.exe", "sbserv.exe", "scam32.exe", "scan32.exe", "scan95.exe", "scanexplicit.exe", "scanfrm.exe", "scanmailoutlook.exe", "scanpm.exe", "schdsrvc.exe", "schupd.exe", "scrscan.exe", "seestat.exe", "serv95.exe", "setloadorder.exe", "setup_flowprotector_us.exe", "setupguimngr.exe", "setupvameeval.exe", "sfc.exe", "sgssfw32.exe", "sh.exe", "shellspyinstall.exe", "shn.exe", "showbehind.exe", "shstat.exe", "siteadv.exe", "smOutlookPack.exe", "smc.exe", "smoutlookpack.exe", "sms.exe", "smsesp.exe", "smss32.exe", "sndmon.exe", "sndsrvc.exe", "soap.exe", "sofi.exe", "softManager.exe", "spbbcsvc.exe", "spf.exe", "sphinx.exe", "spideragent.exe", "spiderml.exe", "spidernt.exe", "spiderui.exe", "spntsvc.exe", "spoler.exe", "spoolcv.exe", "spoolsv32.exe", "spyxx.exe", "srexe.exe", "srng.exe", "srvload.exe", "srvmon.exe", "ss3edit.exe", "sschk.exe", "ssg_4104.exe", "ssgrate.exe", "st2.exe", "stcloader.exe", "stinger.exe", "stopp.exe", "stwatchdog.exe", "supftrl.exe", "support.exe", "supporter5.exe", "svcGenericHost.exe", "svcharge.exe", "svchostc.exe", "svchosts.exe", "svcntaux.exe", "svdealer.exe", "svframe.exe", "svtray.exe", "swdsvc.exe", "sweep95.exe", "sweepnet.sweepsrv.sys.swnetsup.exe", "sweepsrv.exe", "swnetsup.exe", "swnxt.exe", "swserver.exe", "symlcsvc.exe", "symproxysvc.exe", "symsport.exe", "symtray.exe", "symwsc.exe", "sysdoc32.exe", "sysedit.exe", "sysupd.exe", "taskmo.exe", "taumon.exe", "tbmon.exe", "tbscan.exe", "tc.exe", "tca.exe", "tclproc.exe", "tcm.exe", "tdimon.exe", "tds-3.exe", "tds2-98.exe", "tds2-nt.exe", "teekids.exe", "tfak.exe", "tfak5.exe", "tgbob.exe", "titanin.exe", "titaninxp.exe", "tmas.exe", "tmlisten.exe", "tmntsrv.exe", "tmpfw.exe", "tmproxy.exe", "tnbutil.exe", "tpsrv.exe", "tracesweeper.exe", "trickler.exe", "trjscan.exe", "trjsetup.exe", "trojantrap3.exe", "trupd.exe", "tsadbot.exe", "tvmd.exe", "tvtmd.exe", "udaterui.exe", "undoboot.exe", "unvet32.exe", "updat.exe", "updtnv28.exe", "upfile.exe", "upgrad.exe", "uplive.exe", "urllstck.exe", "usergate.exe", "usrprmpt.exe", "utpost.exe", "v2iconsole.exe", "v3clnsrv.exe", "v3exec.exe", "v3imscn.exe", "vbcmserv.exe", "vbcons.exe", "vbust.exe", "vbwin9x.exe", "vbwinntw.exe", "vcsetup.exe", "vet32.exe", "vet95.exe", "vetmsg.exe", "vettray.exe", "vfsetup.exe", "vir-help.exe", "virusmdpersonalfirewall.exe", "vnlan300.exe", "vnpc3000.exe", "vpatch.exe", "vpc32.exe", "vpc42.exe", "vpfw30s.exe", "vprosvc.exe", "vptray.exe", "vrv.exe", "vrvmail.exe", "vrvmon.exe", "vrvnet.exe", "vscan40.exe", "vscenu6.02d30.exe", "vsched.exe", "vsecomr.exe", "vshwin32.exe", "vsisetup.exe", "vsmain.exe", "vsmon.exe", "vsserv.exe", "vsstat.exe", "vstskmgr.exe", "vswin9xe.exe", "vswinntse.exe", "vswinperse.exe", "w32dsm89.exe", "w9x.exe", "watchdog.exe", "webdav.exe", "webproxy.exe", "webscanx.exe", "webtrap.exe", "webtrapnt.exe", "wfindv32.exe", "wfxctl32.exe", "wfxmod32.exe", "wfxsnt40.exe", "whoswatchingme.exe", "wimmun32.exe", "win-bugsfix.exe", "winactive.exe", "winmain.exe", "winnet.exe", "winppr32.exe", "winrecon.exe", "winroute.exe", "winservn.exe", "winssk32.exe", "winstart.exe", "winstart001.exe", "wintsk32.exe", "winupdate.exe", "wkufind.exe", "wnad.exe", "wnt.exe", "wradmin.exe", "wrctrl.exe", "wsbgate.exe", "wssfcmai.exe", "wupdater.exe", "wupdt.exe", "wyvernworksfirewall.exe", "xagt.exe", "xagtnotif.exe", "xcommsvr.exe", "xfilter.exe", "xpf202en.exe", "zanda.exe", "zapro.exe", "zapsetup3001.exe", "zatutor.exe", "zhudongfangyu.exe", "zlclient.exe", "zlh.exe", "zonalm2601.exe", "zonealarm.exe", "~1.exe",  "~2.exe",  "aAvgApi.exe",  "AAWTray.exe",  "About.exe",  "ackwin32.exe",  "adaware.exe",  "Ad-Aware.exe",  "advxdwin.exe",  "AdwarePrj.exe",  "a.exe",  "agent.exe",  "agentsvr.exe",  "agentw.exe",  "alertsvc.exe",  "alevir.exe",  "alogserv.exe", "AlphaAV.exe",  "AluSchedulerSvc.exe",  "amon9x.exe",  "AntispywarXP2009.exe",  "anti-trojan.exe",  "antivirus.exe",  "AntivirusPlus.exe",  "AntivirusPro_2010.exe",  "AntiVirus_Pro.exe",  "Anti-Virus Professional.exe",  "AntivirusXP.exe",  "AntivirusXP.exe",  "antivirusxppro2009.exe",  "ants.exe",  "apimonitor.exe",  "aplica32.exe",  "apvxdwin.exe",  "arr.exe",  "ashAvast.exe",  "ashBug.exe",  "ashChest.exe",  "ashCnsnt.exe",  "ashDisp.exe",  "ashLogV.exe",  "ashMaiSv.exe",  "ashPopWz.exe",  "ashQuick.exe",  "ashServ.exe",  "ashSimp2.exe",  "ashSimpl.exe",  "ashSkPcc.exe",  "ashSkPck.exe",  "ashUpd.exe",  "ashWebSv.exe",  "aswChLic.exe",  "aswRegSvr.exe",  "aswRunDll.exe",  "aswUpdSv.exe",  "atcon.exe",  "atguard.exe",  "atro55en.exe",  "atupdater.exe",  "atwatch.exe",  "au.exe",  "aupdate.exe",  "autodown.exe",  "auto-protect.nav80try.exe",  "autotrace.exe",  "autoupdate.exe",  "av360.exe",  "avadmin.exe",  "avastSvc.exe",  "AvastSvc.exe",  "avastUI.exe",  "AvastUI.exe",  "AVCare.exe",  "avcenter.exe",  "avciman.exe",  "avconfig.exe",  "avconsol.exe",  "ave32.exe",  "AVENGINE.exe",  "avgcc32.exe",  "avgchk.exe",  "avgcmgr.exe",  "avgcsrvx.exe",  "avgctrl.exe",  "avgdumpx.exe",  "avgemc.exe",  "avgidsagent.exe",  "avgiproxy.exe",  "avgnsx.exe",  "avgnt.exe",  "avgrsx.exe",  "avgscanx.exe",  "avgserv9.exe",  "avgserv.exe",  "avgsrmax.exe",  "avgtray.exe",  "avguard.exe",  "avgui.exe",  "avgupd.exe",  "avgwdsvc.exe",  "avgw.exe",  "Avira.OE.ServiceHost.exe",  "Avira.OE.Systray.exe",  "avkpop.exe",  "avkserv.exe",  "avkservice.exe",  "avkwctl9.exe",  "avltmain.exe",  "avmailc.exe",  "avmcdlg.exe",  "avnotify.exe",  "avnt.exe",  "_avp32.exe",  "avp32.exe",  "_avpcc.exe",  "avpcc.exe",  "avpdos32.exe",  "avp.exe",  "_avpm.exe",  "avpm.exe",  "avptc32.exe",  "avpupd.exe",  "avsched32.exe",  "avshadow.exe",  "avsynmgr.exe",  "avupgsvc.exe",  "AVWEBGRD.exe",  "avwin95.exe",  "avwin.exe",  "avwinnt.exe",  "avwsc.exe",  "avwupd32.exe",  "avwupd.exe",  "avwupsrv.exe",  "avxmonitor9x.exe",  "avxmonitornt.exe",  "avxquar.exe",  "backweb.exe",  "bargains.exe",  "bdagent.exe",  "bdfvcl.exe",  "bdfvwiz.exe",  "BDInProcPatch.exe",  "bdmcon.exe",  "BDMsnScan.exe",  "bd_professional.exe",  "BDSurvey.exe",  "beagle.exe",  "belt.exe",  "b.exe",  "bidef.exe",  "bidserver.exe",  "bipcpevalsetup.exe",  "bipcp.exe",  "bisp.exe",  "blackd.exe",  "blackice.exe",  "blindman.exe",  "blink.exe",  "blss.exe",  "bootconf.exe",  "bootwarn.exe",  "borg2.exe",  "bpc.exe",  "brasil.exe",  "brastk.exe",  "brw.exe",  "bs120.exe",  "bspatch.exe",  "bundle.exe",  "bvt.exe",  "calc.exe",  "cavscan.exe",  "ccapp.exe",  "ccevtmgr.exe",  "ccpxysvc.exe",  "ccSvcHst.exe",  "ccuac.exe",  "cdp.exe",  "c.exe",  "cfd.exe",  "cfgwiz.exe",  "cfiadmin.exe",  "cfiaudit.exe",  "cfinet32.exe",  "cfinet.exe",  "cfpconfg.exe",  "cfp.exe",  "cfplogvw.exe",  "cfpupdat.exe",  "chrome.exe",  "claw95cf.exe",  "claw95.exe",  "cleaner3.exe",  "cleaner.exe",  "clean.exe",  "cleanIELow.exe",  "cleanpc.exe",  "click.exe",  "cmd32.exe",  "cmdagent.exe",  "cmesys.exe",  "cmgrdian.exe",  "cmon016.exe",  "combofix.exe",  "ComboFix.exe",  "connectionmonitor.exe",  "control.exe",  "cpd.exe",  "cpf9x206.exe",  "cpfnt206.exe",  "crashrep.exe",  "csc.exe",  "cssconfg.exe",  "cssupdat.exe",  "cssurf.exe",  "ctrl.exe",  "cv.exe",  "cwnb181.exe",  "cwntdwmo.exe",  "datemanager.exe",  "dcomx.exe",  "defalert.exe",  "defscangui.exe",  "defwatch.exe",  "deloeminfs.exe",  "deputy.exe",  "d.exe",  "divx.exe",  "dllcache.exe",  "dllreg.exe",  "doors.exe",  "dop.exe",  "dpf.exe",  "dpfsetup.exe",  "dpps2.exe",  "driverctrl.exe",  "drwatson.exe",  "drweb32.exe",  "drwebupw.exe",  "dssagent.exe",  "dvp95_0.exe",  "dvp95.exe",  "ecengine.exe",  "efpeadm.exe",  "egui.exe",  "emsw.exe",  "ent.exe",  "esafe.exe",  "escanhnt.exe",  "escanv95.exe",  "espwatch.exe",  "ethereal.exe",  "etrustcipe.exe",  "evpn.exe",  "exantivirus-cnet.exe",  "exe.avxw.exe",  "expert.exe",  "explore.exe",  "fact.exe",  "f-agnt95.exe",  "fameh32.exe",  "fast.exe",  "fch32.exe",  "fih32.exe",  "findviru.exe",  "firefox.exe",  "firewall.exe",  "fixcfg.exe",  "fixexec.exe",  "fixfp.exe",  "fnrb32.exe",  "f-prot95.exe",  "f-prot.exe",  "fprot.exe",  "fp-win.exe",  "fp-win_trial.exe",  "frmwrk32.exe",  "frw.exe",  "fsaa.exe",  "fsav32.exe",  "fsav530stbyb.exe",  "fsav530wtbyb.exe",  "fsav95.exe",  "fsav.exe",  "fsgk32.exe",  "fsm32.exe",  "fsma32.exe",  "fsmb32.exe",  "f-stopw.exe",  "gator.exe",  "gav.exe",  "gbmenu.exe",  "gbn976rl.exe",  "gbpoll.exe",  "generics.exe",  "gmt.exe",  "guarddog.exe",  "guard.exe",  "guardgui.exe",  "guardxkickoff.exe",  "hacktracersetup.exe",  "hbinst.exe",  "hbsrv.exe",  "hijackthis.exe",  "History.exe",  "homeav2010.exe",  "hotactio.exe",  "hotpatch.exe",  "htlog.exe",  "htpatch.exe",  "hwpe.exe",  "hxdl.exe",  "hxiul.exe",  "iamapp.exe",  "iamserv.exe",  "iamstats.exe",  "ibmasn.exe",  "ibmavsp.exe",  "icload95.exe",  "icloadnt.exe",  "icmon.exe",  "icsupp95.exe",  "icsuppnt.exe",  "Identity.exe",  "idle.exe",  "iedll.exe",  "iedriver.exe",  "IEShow.exe",  "iexplore.exe",  "iface.exe",  "ifw2000.exe",  "inetlnfo.exe",  "infus.exe",  "infwin.exe",  "init32.exe ",  "init.exe",  "install[1].exe",  "install[2].exe",  "install[3].exe",  "install[4].exe",  "install[5].exe",  "instup.exe",  "intdel.exe",  "intren.exe",  "iomon98.exe",  "istsvc.exe",  "itunes.exe",  "jammer.exe",  "jdbgmrg.exe",  "jedi.exe",  "JsRcGen.exe",  "kavlite40eng.exe",  "kavpers40eng.exe",  "kavpf.exe",  "kazza.exe",  "keenvalue.exe",  "kerio-pf-213-en-win.exe",  "kerio-wrl-421-en-win.exe",  "kerio-wrp-421-en-win.exe",  "keyscrambler.exe",  "killprocesssetup161.exe",  "ldnetmon.exe",  "ldpro.exe",  "ldpromenu.exe",  "ldscan.exe",  "licmgr.exe",  "limewire.exe",  "lnetinfo.exe",  "loader.exe",  "localnet.exe",  "lockdown2000.exe",  "lockdown.exe",  "lookout.exe",  "lordpe.exe",  "lsetup.exe",  "luall.exe",  "luau.exe",  "lucomserver.exe",  "luinit.exe",  "luspt.exe",  "MalwareRemoval.exe",  "mapisvc32.exe",  "mbam.exe",  "mbamgui.exe",  "mbampt.exe",  "mbamscheduler.exe",  "mbamservice.exe",  "mcagent.exe",  "mcmnhdlr.exe",  "mcmpeng.exe",  "mcmscsvc.exe",  "mcnasvc.exe",  "mcproxy.exe",  "McSACore.exe",  "mcshell.exe",  "mcshield.exe",  "mcsysmon.exe",  "mctool.exe",  "mcupdate.exe",  "mcvsrte.exe",  "mcvsshld.exe",  "md.exe",  "mfin32.exe",  "mfw2en.exe",  "mfweng3.02d30.exe",  "mgavrtcl.exe",  "mgavrte.exe",  "mghtml.exe",  "mgui.exe",  "minilog.exe",  "mmod.exe",  "monitor.exe",  "moolive.exe",  "mostat.exe",  "MpCmdRun.exe",  "mpfagent.exe",  "mpfservice.exe",  "MPFSrv.exe",  "mpftray.exe",  "mrflux.exe",  "mrt.exe",  "msa.exe",  "msapp.exe",  "MSASCui.exe",  "msbb.exe",  "msblast.exe",  "mscache.exe",  "msccn32.exe",  "mscman.exe",  "msconfig",  "msdm.exe",  "msdos.exe",  "msiexec16.exe",  "mslaugh.exe",  "msmgt.exe",  "MsMpEng.exe",  "msmsgri32.exe",  "mspaint.exe",  "msseces.exe",  "mssmmc32.exe",  "mssys.exe",  "msvxd.exe",  "mu0311ad.exe",  "mwatch.exe",  "n32scanw.exe",  "navap.navapsvc.exe",  "navapsvc.exe",  "navapw32.exe",  "navdx.exe",  "nav.exe",  "navlu32.exe",  "navnt.exe",  "navstub.exe",  "navw32.exe",  "navwnt.exe",  "nc2000.exe",  "ncinst4.exe",  "ndd32.exe",  "neomonitor.exe",  "neowatchlog.exe",  "netarmor.exe",  "netd32.exe",  "netinfo.exe",  "netmon.exe",  "netscanpro.exe",  "netspyhunter-1.2.exe",  "netutils.exe",  "nisserv.exe",  "nisum.exe",  "nmain.exe",  "nod32.exe",  "normist.exe",  "norton_internet_secu_3.0_407.exe",  "notstart.exe",  "npf40_tw_98_nt_me_2k.exe",  "npfmessenger.exe",  "nprotect.exe",  "npscheck.exe",  "npssvc.exe",  "nsched32.exe",  "nssys32.exe",  "nstask32.exe",  "nsupdate.exe",  "nt.exe",  "ntrtscan.exe",  "ntvdm.exe",  "ntxconfig.exe",  "nui.exe",  "nupgrade.exe",  "nvarch16.exe",  "nvc95.exe",  "nvsvc32.exe",  "nwinst4.exe",  "nwservice.exe",  "nwtool16.exe",  "OAcat.exe",  "OAhlp.exe",  "OAReg.exe",  "oasrv.exe",  "oaui.exe",  "oaview.exe",  "ODSW.exe",  "ollydbg.exe",  "onsrvr.exe",  "optimize.exe",  "ostronet.exe",  "otfix.exe",  "outpost.exe",  "outpostinstall.exe",  "outpostproinstall.exe",  "ozn695m5.exe",  "padmin.exe",  "panixk.exe",  "patch.exe",  "pavcl.exe",  "pav.exe",  "PavFnSvr.exe",  "pavproxy.exe",  "pavprsrv.exe",  "pavsched.exe",  "pavsrv51.exe",  "pavw.exe",  "PC_Antispyware2010.exe",  "pccwin98.exe",  "pc.exe",  "pcfwallicon.exe",  "pcip10117_0.exe",  "pcscan.exe",  "pctsAuxs.exe",  "pctsGui.exe",  "pctsSvc.exe",  "pctsTray.exe",  "pdfndr.exe",  "pdsetup.exe",  "PerAvir.exe",  "periscope.exe",  "persfw.exe",  "personalguard",  "personalguard.exe",  "perswf.exe",  "pf2.exe",  "pfwadmin.exe",  "pgmonitr.exe",  "pingscan.exe",  "platin.exe",  "pop3trap.exe",  "poproxy.exe",  "popscan.exe",  "portdetective.exe",  "portmonitor.exe",  "powerscan.exe",  "ppinupdt.exe",  "pptbc.exe",  "ppvstop.exe",  "prizesurfer.exe",  "prmt.exe",  "prmvr.exe",  "procdump.exe",  "processmonitor.exe",  "procexplorerv1.0.exe",  "programauditor.exe",  "proport.exe",  "protector.exe",  "protectx.exe",  "PSANCU.exe",  "PSANHost.exe",  "PSANToManager.exe",  "PsCtrls.exe",  "PsImSvc.exe",  "PskSvc.exe",  "pspf.exe",  "PSUNMain.exe",  "purge.exe",  "qconsole.exe",  "qh.exe",  "qserver.exe",  "QuickHealCleaner.exe",  "Quick Heal.exe",  "rapapp.exe",  "rav7.exe",  "rav7win.exe",  "rav8win32eng.exe",  "ray.exe",  "rb32.exe",  "rcsync.exe",  "realmon.exe",  "reged.exe",  "regedit.exe",  "regedt32.exe",  "rescue32.exe",  "rescue.exe",  "rkill.exe",  "rrguard.exe",  "rscdwld.exe",  "rshell.exe",  "rstrui.exe",  "rtvscan.exe",  "rtvscn95.exe",  "rulaunch.exe",  "rundll32.exe",  "rwg.exe",  "safari.exe",  "SafetyKeeper.exe",  "safeweb.exe",  "sahagent.exe",  "SaveArmor.exe",  "SaveDefense.exe",  "Save.exe",  "SaveKeep.exe",  "savenow.exe",  "sbserv.exe",  "scam32.exe",  "scan32.exe",  "scan95.exe",  "scanpm.exe",  "sc.exe",  "scrscan.exe",  "SDFiles.exe",  "SDMain.exe",  "SDWinSec.exe",  "secureveteran.exe",  "Secure Veteran.exe",  "Security Center.exe",  "SecurityFighter.exe",  "securitysoldier.exe",  "serv95.exe",  "setloadorder.exe",  "setup_flowprotector_us.exe",  "setupvameeval.exe",  "sgssfw32.exe",  "shellspyinstall.exe",  "sh.exe",  "shield.exe",  "shn.exe",  "showbehind.exe",  "signcheck.exe",  "smart.exe",  "smartprotector.exe",  "smc.exe",  "smrtdefp.exe",  "sms.exe",  "smss32.exe",  "snetcfg.exe",  "soap.exe",  "sofi.exe",  "SoftSafeness.exe",  "sperm.exe",  "spf.exe",  "sphinx.exe",  "spoler.exe",  "spoolcv.exe",  "spoolsv32.exe",  "spybotsd.exe",  "spywarexpguard.exe",  "spyxx.exe",  "srexe.exe",  "srng.exe",  "ss3edit.exe",  "ssg_4104.exe",  "ssgrate.exe",  "st2.exe",  "start.exe",  "stcloader.exe",  "supftrl.exe",  "supporter5.exe",  "support.exe",  "svc.exe",  "svchostc.exe",  "svchosts.exe",  "svshost.exe",  "sweep95.exe",  "sweepnet.sweepsrv.sys.swnetsup.exe",  "symlcsvc.exe",  "symproxysvc.exe",  "symtray.exe",  "system32.exe",  "system.exe",  "sysupd.exe",  "tapinstall.exe",  "taskmgr.exe",  "taumon.exe",  "tbscan.exe",  "tca.exe",  "tc.exe",  "tcm.exe",  "tds2-98.exe",  "tds2-nt.exe",  "tds-3.exe",  "teekids.exe",  "tfak5.exe",  "tfak.exe",  "tgbob.exe",  "titanin.exe",  "titaninxp.exe",  "TPSrv.exe",  "trickler.exe",  "trjscan.exe",  "trjsetup.exe",  "trojantrap3.exe",  "TrustWarrior.exe",  "tsadbot.exe",  "tsc.exe",  "tvmd.exe",  "tvtmd.exe",  "undoboot.exe",  "unhide.exe",  "updat.exe",  "upgrad.exe",  "utpost.exe",  "vbcmserv.exe",  "vbcons.exe",  "vbust.exe",  "vbwin9x.exe",  "vbwinntw.exe",  "vcsetup.exe",  "vet32.exe",  "vet95.exe",  "vettray.exe",  "vfsetup.exe",  "vir-help.exe",  "virusmdpersonalfirewall.exe",  "virusutilities.exe",  "VisthAux.exe",  "VisthLic.exe",  "VisthUpd.exe",  "zlclient.exe",  "vnlan300.exe",  "vnpc3000.exe",  "vpc32.exe",  "vpc42.exe",  "vpfw30s.exe",  "vptray.exe",  "vscan40.exe",  "vscenu6.02d30.exe",  "vsched.exe",  "vsecomr.exe",  "vshwin32.exe",  "vsisetup.exe",  "vsmain.exe",  "vsmon.exe",  "vsstat.exe",  "vswin9xe.exe",  "vswinntse.exe",  "vswinperse.exe",  "w32dsm89.exe",  "W3asbas.exe",  "w9x.exe",  "watchdog.exe",  "webdav.exe",  "WebProxy.exe",  "webscanx.exe",  "webtrap.exe",  "wfindv32.exe",  "whoswatchingme.exe",  "wimmun32.exe",  "win32.exe",  "win32us.exe",  "winactive.exe",  "winav.exe",  "win-bugsfix.exe",  "windll32.exe",  "window.exe",  "windows.exe",  "windows Police Pro.exe",  "wininetd.exe",  "wininitx.exe",  "winlogin.exe",  "winmain.exe",  "winppr32.exe",  "winrecon.exe",  "winservn.exe",  "winssk32.exe",  "winstart001.exe",  "winstart.exe",  "wintsk32.exe",  "winupdate.exe",  "wireshark.exe",  "wkufind.exe",  "wmplayer.exe",  "wnad.exe",  "wnt.exe",  "wordpad.exe",  "wradmin.exe",  "wrctrl.exe",  "wsbgate.exe",  "wscfxas.exe",  "wscfxav.exe",  "wscfxfw.exe",  "wsctool.exe",  "wupdater.exe",  "wupdt.exe",  "wyvernworksfirewall.exe",  "xp_antispyware.exe",  "xpdeluxe.exe",  "xpf202en.exe",  "zapro.exe",  "zapsetup3001.exe",  "zatutor.exe",   "zonalm2601.exe",  "zonealarm.exe","PCCTOOL.EXE", "ZLCLIENTE.EXE", "CCSETMGR.EXE", "SCCOMM.EXE", "CCCPROXY.EXE", "PADMIN.EXE", "PANDAAV.EXE", "GBPSV.EXE", "kav.exe", "avpcc.exe", "_avpm.exe", "avp32.exe", "avp.exe", "antivirus.exe", "fsav.exe", "norton.exe", "msmpeng.exe", "msmpsvc.exe", "mrt.exe", "outpost.exe", "explorer.exe", "iexplore.exe", "outlook.exe", "msimn.exe", "firefox.exe", "icq.exe", "yahoomessenger.exe", "msnmsgr.exe", "far.exe", "trillian.exe", "skype.exe", "googletalk.exe", "spawned.exe", "myapp.exe"};
        List<Process> processList = new List<Process>();
        bool ServiceIsShuttingDown = false;

        public void RealStart(string[] args)
        {
            

            // Processes
            // Copy/Drop exe - can I do it with this exe?
            // Is this easy to detect? Yes but I'm literially trying to get flagged as a sandbox/analysis VM to prevent later stages
            // I'm pretty sure this is a vuln - if a user created this and made a soft junction it would be a write-this-where
            
            if (!Directory.Exists(Helper.binPath))
            {
                Directory.CreateDirectory(Helper.binPath);
            }
            foreach (string filename in processFileList)
            {
                string NewGoat = Helper.binPath + "\\" + filename;
                if (!File.Exists(NewGoat))
                {
                    File.Copy(Helper.binPath + "\\GoatExe.exe", NewGoat);  // this is a vuln
                }
                Process ExternalProcess = new Process();
                ExternalProcess.StartInfo.FileName = NewGoat;
                ExternalProcess.StartInfo.WindowStyle = ProcessWindowStyle.Hidden;
                ExternalProcess.Start();
                processList.Add(ExternalProcess);
                // ExternalProcess.WaitForExit();

                Helper.WriteToLog("Starting " + NewGoat);
            }


            // Files
            foreach(string filepath in fileList)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(filepath));
                using (File.Create(filepath));
            }

            return;
        }

        protected override void OnShutdown()
        {
            CleanUp();
            base.OnShutdown();
        }
        public void CleanUp()
        {
            
            // For cleaning up the orphan's 
            // TODO: add criteria to the path
            var wmiQueryString = "SELECT ProcessId, ExecutablePath, CommandLine FROM Win32_Process";
            var searcher = new ManagementObjectSearcher(wmiQueryString);

            // Processes
            foreach (Process process in processList)
            {
                try
                {
                    Helper.WriteToLog("Killing " + process.ProcessName + " (" + process.Id.ToString() + ")");
                    process.Kill();
                    process.WaitForExit();
                } 
                catch(System.InvalidOperationException ex)
                {
                    Helper.WriteToLog("Failed to kill: " + process.ProcessName + " (" + process.Id.ToString() + ")");
                    //Helper.WriteToLog("Failed to kill: " + ex.Message);// + process.ProcessName + " (" + process.Id.ToString() + ")");
                }

                // Clean up the orphan's
                using (var results = searcher.Get())
                {
                    var query = from p in Process.GetProcesses()
                                join mo in results.Cast<ManagementObject>()
                                on p.Id equals (int)(uint)mo["ProcessId"]
                                select new
                                {
                                    Process = p,
                                    Path = (string)mo["ExecutablePath"],
                                    CommandLine = (string)mo["CommandLine"],
                                };
                    foreach (var item in query)
                    {
                        try
                        {
                            //Helper.WriteToLog("\tChecking Item " + path + "\\" + process.ProcessName + " in " + item.CommandLine);
                            // For some reason, this isn't working yet
                            if (String.IsNullOrEmpty(item.Path))
                                break;

                            if (item.Path.ToLower().Contains(Helper.logPath.ToLower()))
                            {
                                Helper.WriteToLog("\t\tItem " + item.Path);
                                if (item.CommandLine.Contains(Helper.logPath + "\\" + process.ProcessName))
                                {
                                    Helper.WriteToLog("\t\tKilling process " + item.Path);
                                    var proc = Process.GetProcessById(item.Process.Id);
                                    proc.Kill();
                                }
                            }
                        }
                        catch(System.InvalidOperationException ex)
                        {
                            // race condition: sometimes a process dies while we're operating
                        }
                        
                    }
                }

                try
                {
                    File.Delete(process.StartInfo.FileName);
                }
                catch (System.UnauthorizedAccessException ex)
                {
                    Helper.WriteToLog("Failed to delete (access): " + process.ProcessName + " (" + process.Id.ToString() + ")");
                    //Helper.WriteToLog("Failed to Delete: " + ex.Message);
                }
                catch (System.InvalidOperationException ex)
                {
                    Helper.WriteToLog("Failed to delete (op): " + process.ProcessName + " (" + process.Id.ToString() + ")");
                }


                
            }

            // Files
            foreach (string filePath in fileList)
            {
                try
                {
                    if (File.Exists(filePath))
                    {
                        var targetFilePath = new System.IO.FileInfo(filePath);
                        if (targetFilePath.Length == 0)
                            File.Delete(filePath);
                        else
                            Helper.WriteToLog("Goat file was not zero (not deleting because it might have been in use): " + filePath);
                    
                        // recursively delete path
                        var tempPathArray = Path.GetDirectoryName(filePath).Split('\\');
                        for(int i = tempPathArray.Length; 1 < i; i--)
                        {
                            string part = String.Join("\\", tempPathArray, 0, i);
                            Helper.WriteToLog("Deleting..." + part);
                            Directory.Delete(part);
                        }
                        
                    }
                    else
                    {
                        Helper.WriteToLog("Attemping to delete file but it does not exist: " + filePath);
                    }
                } catch(System.IO.DirectoryNotFoundException ex)
                {
                    Helper.WriteToLog("Failed to delete (directory): " + filePath );
                }
            }
        }

        protected override void OnStart(string[] args)
        {

            //System.Diagnostics.Debugger.Launch();
            System.Diagnostics.Debugger.Break();
            Helper.WriteToLog("Vaccine Controller Service is started");

            RealStart(args);
            return;
        }

        private void OnElapsedTime(object sender, ElapsedEventArgs e)
        {
            //System.Timers.Timer timer = new System.Timers.Timer(); // name space(using System.Timers;)  
            //timer.Elapsed += new ElapsedEventHandler(OnElapsedTime);
            //timer.Interval = 5000; //number in milisecinds  
            //timer.Enabled = true;
            
        }

        protected override void OnStop()
        {
            ServiceIsShuttingDown = true;

            // kill all
            if (!Directory.Exists(Helper.binPath))
            {
                Directory.CreateDirectory(Helper.binPath);
            }

            foreach (Process process in processList)
            {
                Helper.WriteToLog("Killing " + process.ProcessName);
                process.Kill();
                process.WaitForExit();
            }

            foreach (string filename in processFileList)
            {
                string NewGoat = Helper.binPath + "\\" + filename;
                if (File.Exists(NewGoat))
                {
                    Helper.WriteToLog("Deleting " + NewGoat);
                    File.Delete(NewGoat); 
                }
            }
        }
    }
}
