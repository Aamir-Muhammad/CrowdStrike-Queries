// Vinci RAT via Malicious Microsoft Store App (ETPS Ltd "Setup Assistant") - Hunt and IOC Sweep
// Covers the Electron Store-app backdoor (Store product ID, package install and per-user data paths), Store-app spawned non-interactive PowerShell, Vinci stager scheduled-task persistence, AMSI ScanContent method-handle bypass, Vinci C2 protocol artefacts, and RAT execution (reverse shell, hidden encoded PowerShell, Temp script and DLL execution)
// Source: https://www.esentire.com/blog/vinci-rat-lives-in-the-microsoft-store
// Author: Aamir Muhammad
defineTable(query={event_platform = "Win" #event_simpleName = /ProcessRollup2/iF ImageFileName = /\\Program Files\\WindowsApps\\/iF ImageFileName != /\\WindowsApps\\(Microsoft|OpenAI\.Codex)[^\\]*\\/iF | StoreAppImage := ImageFileName}, include=[aid, TargetProcessId, StoreAppImage], name="StoreAppProcs")
| event_platform = "Win"
| #event_simpleName = /ProcessRollup2|ScriptControlScanInfo|ScheduledTaskRegistered|ScheduledTaskModified|InstalledApplication|DnsRequest|NetworkConnectIP4|NetworkReceiveAcceptIP4|Written$/iF
| FileRef := coalesce([TargetFileName, ImageFileName])
| Detail := coalesce([CommandLine, ScriptContent, TaskXml])
| case {
    SHA256HashData = /^(8beaa8db7b85c08de59313a53c67e7ed0f1c62cd54991555d41561b68c49808f|28ef014272655afc4e5246c1661abf81a7807e2a3e445cbdf00fa73aaab08414|422fed3be685f2ccb5bdfbad489584d11e9b266c61eb8c5d521e4f7c7d2ff341|8eea1de7ad1e4483b8c92f484662a4d67b7a0343fcfe9a233997a39a9c8bfd96|5d05b6b278fe0733ed796ffc9bd322b46d964eeb4f9a72e8737ae9fdb062c0f5|7e68eeee6a3e02a1c80dc743234a51bc32c0b377baa1042b9484b70cde9176f3|2a4ea0bce6e7d5c182a2af9ac0a6bd040b0fcb3671d8f7342d68a0c0a745128f)$/i
        | HuntLogic := "VinciRAT_IOC_Hash_Match"
        | SeverityTier := "Critical"
        | HuntObject := format("%s | %s", field=[SHA256HashData, FileRef]);
    DomainName = /(^|\.)(codes-team\.com|setup-assistant\.com|monkeysholder\.info)$/i
        | HuntLogic := "VinciRAT_IOC_Domain_Match"
        | SeverityTier := "Critical"
        | HuntObject := format("%s", field=[DomainName]);
    RemoteAddressIP4 = /^(67\.43\.239\.139)$/
        | HuntLogic := "VinciRAT_IOC_IP_Match"
        | SeverityTier := "Critical"
        | HuntObject := format("%s:%s", field=[RemoteAddressIP4, RemotePort]);
    Detail = /codes-team\.com|setup-assistant\.com|monkeysholder\.info|67\.43\.239\.139|\b_s05F\b|9mvx5x2kgfzf/iF
        | HuntLogic := "VinciRAT_IOC_CommandLine_Script_Or_Task_Match"
        | SeverityTier := "Critical"
        | HuntObject := format("%s | %s", field=[FileRef, Detail]);
    #event_simpleName = InstalledApplication AppVendor = /ETPS/iF
        | HuntLogic := "Malicious_Store_App_Installed_ETPS_Setup_Assistant"
        | SeverityTier := "Critical"
        | HuntObject := format("%s | %s | %s", field=[AppName, AppVendor, AppPath]);
    FileRef = /\\(Program Files\\WindowsApps|AppData\\Local\\Packages)\\[^\\_]*(ETPS|SetupAssistant|Setup\.Assistant)[^\\_]*_/iF
        | HuntLogic := "Malicious_Store_App_Package_Path"
        | SeverityTier := "High"
        | HuntObject := format("%s | %s", field=[FileRef, CommandLine]);
    Detail = /iUtils\$/F Detail = /canContent\$/F
        | HuntLogic := "Vinci_AMSI_ScanContent_MethodHandle_Swap"
        | SeverityTier := "Critical"
        | HuntObject := format("%s", field=[Detail]);
    Detail = /WinHttp\.WinHttpRequest\.5\.1/iF Detail = /Trace-Id/iF Detail = /Request-Id/iF Detail = /Client-Id/iF
        | HuntLogic := "Vinci_C2_Protocol_Custom_Headers"
        | SeverityTier := "Critical"
        | HuntObject := format("%s", field=[Detail]);
    Detail = /ScanContent|AmsiUtils/iF Detail = /MethodHandle/iF Detail = /Marshal\]::Copy/iF
        | HuntLogic := "AMSI_Bypass_Method_Handle_Overwrite"
        | SeverityTier := "High"
        | HuntObject := format("%s", field=[Detail]);
    #event_simpleName = /ProcessRollup2/iF FileName = /^(powershell|pwsh)\.exe$/iF CommandLine = /-NoProfile\s+-NonInteractive\s+-(Command\s+-\s*$|EncodedCommand\b)/iF
        | match(file="StoreAppProcs", field=[aid, ParentProcessId], column=[aid, TargetProcessId], strict=true)
        | HuntLogic := "Store_App_Spawned_NonInteractive_PowerShell"
        | SeverityTier := "High"
        | HuntObject := format("%s -> %s", field=[StoreAppImage, CommandLine]);
    #event_simpleName = /ScheduledTaskRegistered|ScheduledTaskModified/iF TaskXml = /PT10M/iF TaskXml = /powershell/iF TaskXml = /\s-e(nc(odedcommand)?)?\s|FromBase64String|\biex\b|Invoke-Expression|-W(indowStyle)?\s+Hidden/iF
        | HuntLogic := "Scheduled_Task_10min_Obfuscated_PowerShell"
        | SeverityTier := "High"
        | HuntObject := format("%s | %s %s", field=[TaskName, TaskExecCommand, TaskExecArguments]);
    #event_simpleName = /ProcessRollup2/iF FileName = /^cmd\.exe$/iF ParentBaseFileName = /^(powershell|pwsh)\.exe$/iF CommandLine = /\/K\s+chcp\s+65001/iF
        | HuntLogic := "Vinci_Reverse_Shell_Cmd_Chcp65001"
        | SeverityTier := "High"
        | HuntObject := format("%s", field=[CommandLine]);
    #event_simpleName = /ProcessRollup2/iF FileName = /^(powershell|pwsh)\.exe$/iF ParentBaseFileName = /^(powershell|pwsh)\.exe$/iF CommandLine = /-NoProfile\s+-NonI\s+-W\s+Hidden\s+-enc\s/iF
        | HuntLogic := "Vinci_Fileless_Hidden_Encoded_PowerShell"
        | SeverityTier := "High"
        | HuntObject := format("%s", field=[CommandLine]);
    #event_simpleName = /ProcessRollup2/iF FileName = /^(powershell|pwsh)\.exe$/iF ParentBaseFileName = /^(powershell|pwsh)\.exe$/iF CommandLine = /-NoProfile\s+-ExecutionPolicy\s+Bypass\s+-File\s+"?[^"]*\\AppData\\Local\\Temp\\\d+\.ps1/iF
        | HuntLogic := "Vinci_Temp_Numeric_PS1_Execution"
        | SeverityTier := "High"
        | HuntObject := format("%s", field=[CommandLine]);
    #event_simpleName = /ProcessRollup2/iF (FileName = /^rundll32\.exe$/iF or OriginalFilename = /^rundll32\.exe$/iF) ParentBaseFileName = /^(powershell|pwsh)\.exe$/iF CommandLine = /\\AppData\\Local\\Temp\\[^\\"]+\.dll/iF
        | HuntLogic := "Vinci_Temp_DLL_Via_Rundll32_From_PowerShell"
        | SeverityTier := "High"
        | HuntObject := format("%s", field=[CommandLine]);
  }
| $ProcessTree2()
| default(field=UserName, value="-", replaceEmpty=true)
| default(field=ProcessTree, value="-", replaceEmpty=true)
| HuntObjectRaw := HuntObject
| case {
    SeverityTier = "Critical";
    *
        | replace("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", with="<GUID>", field=HuntObject, as=HuntObject)
        | replace("_[0-9a-fA-F]{6,}\\b", with="_*", field=HuntObject, as=HuntObject)
        | replace("\\b\\d{8,}\\b", with="*", field=HuntObject, as=HuntObject);
  }
| replace("\\\\Users\\\\[^\\\\]+\\\\", with="\\\\Users\\\\*\\\\", field=HuntObject, as=HuntObject)
| replace("\\\\Users\\\\[^\\\\]+\\\\", with="\\\\Users\\\\*\\\\", field=ProcessTree, as=ProcessTree)
| groupBy([HuntLogic, SeverityTier, ProcessTree, HuntObject], function=[min(@timestamp, as=FirstSeenEpoch), max(@timestamp, as=LastSeenEpoch), count(as=EventCount), count(ComputerName, distinct=true, as=DeviceCount), count(HuntObjectRaw, distinct=true, as=Variants), collect([ComputerName, UserName], limit=10)], limit=max)
          |DeviceCount<50
| FirstSeen := formatTime(format="%e %b %Y %r", field=FirstSeenEpoch, locale=en_UAE, timezone="Asia/Dubai")
| LastSeen := formatTime(format="%e %b %Y %r", field=LastSeenEpoch, locale=en_UAE, timezone="Asia/Dubai")
| sort(SeverityTier, order=asc, limit=max)
| select([FirstSeen, LastSeen, HuntLogic, SeverityTier, DeviceCount, EventCount, Variants, ComputerName, UserName, ProcessTree, HuntObject])
