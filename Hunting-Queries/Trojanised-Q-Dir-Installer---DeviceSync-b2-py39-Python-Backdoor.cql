// Trojanised Q-Dir Installer - DeviceSync b2 py39 Python Backdoor - Quick Sweep
// Covers the backdoor install folder, python.exe running check_deps.py / py_client_b2_dll.py, 7zr.exe archive extraction in Windows\Temp, the Q-Dir decoy run from Users\Public, C2 8.210.69.51 (9876/443) and known hashes
// Source: Advisory - trojanised Q-Dir installer (b2 py39 backdoor)
// Author: Aamir Muhammad
event_platform = "Win"
#event_simpleName = /ProcessRollup2|NetworkConnectIP4|NetworkReceiveAcceptIP4|Written$/iF
| FileRef := coalesce([TargetFileName, ImageFileName])
| case {
    SHA256HashData = /^(551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d|2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c|40ef846a2ba6fa5b072d4314916a8dea6cc284244e53a14aa190f58342f85c46)$/i
        | HuntLogic := "B2Py39_IOC_Hash_Match"
        | SeverityTier := "Critical"
        | HuntObject := format("%s | %s", field=[SHA256HashData, FileRef]);
    RemoteAddressIP4 = /^8\.210\.69\.51$/
        | HuntLogic := "B2Py39_IOC_C2_IP_Connection"
        | SeverityTier := "Critical"
        | HuntObject := format("%s:%s", field=[RemoteAddressIP4, RemotePort]);
    CommandLine = /check_deps\.py|py_client_b2_dll\.py|b2_py39_agent\.7z|8\.210\.69\.51|\\DeviceSync\\b2\\py39/iF
        | HuntLogic := "B2Py39_IOC_CommandLine_Match"
        | SeverityTier := "Critical"
        | HuntObject := format("%s | %s", field=[ImageFileName, CommandLine]);
    FileRef = /\\ProgramData\\Microsoft\\DeviceSync\\b2\\py39\\|\\Windows\\Temp\\b2_py39_agent\.7z$|\\(check_deps|py_client_b2_dll)\.py$/iF
        | HuntLogic := "B2Py39_IOC_File_Artifact"
        | SeverityTier := "Critical"
        | HuntObject := format("%s", field=[FileRef]);
    #event_simpleName = /ProcessRollup2/iF (FileName = /^pythonw?\.exe$/iF or OriginalFilename = /^pythonw?\.exe$/iF) ImageFileName = /\\ProgramData\\Microsoft\\/iF
        | HuntLogic := "Python_Running_From_ProgramData_Microsoft"
        | SeverityTier := "High"
        | HuntObject := format("%s | %s", field=[ImageFileName, CommandLine]);
    #event_simpleName = /ProcessRollup2/iF (FileName = /^7zr\.exe$/iF or OriginalFilename = /^7zr\.exe$/iF) ImageFileName = /\\Windows\\Temp\\/iF
        | HuntLogic := "7zr_Extraction_From_Windows_Temp"
        | SeverityTier := "High"
        | HuntObject := format("%s | %s", field=[ImageFileName, CommandLine]);
    #event_simpleName = /ProcessRollup2/iF ImageFileName = /\\Users\\Public\\[^\\]*q-?dir[^\\]*\.exe$/iF
        | HuntLogic := "QDir_Decoy_Installer_From_Users_Public"
        | SeverityTier := "High"
        | HuntObject := format("%s | %s", field=[ImageFileName, CommandLine]);
    #event_simpleName = NetworkConnectIP4 RemotePort = 9876 | !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10"])
        | HuntLogic := "Outbound_Connection_Port_9876"
        | SeverityTier := "Medium"
        | HuntObject := format("%s:%s", field=[RemoteAddressIP4, RemotePort]);
  }
| $ProcessTree2()
| default(field=UserName, value="-", replaceEmpty=true)
| default(field=ProcessTree, value="-", replaceEmpty=true)
| groupBy([HuntLogic, SeverityTier, ProcessTree, HuntObject], function=[min(@timestamp, as=FirstSeenEpoch), max(@timestamp, as=LastSeenEpoch), count(as=EventCount), count(ComputerName, distinct=true, as=DeviceCount), collect([ComputerName, UserName], limit=200000)], limit=max)
| FirstSeen := formatTime(format="%e %b %Y %r", field=FirstSeenEpoch, locale=en_UAE, timezone="Asia/Dubai")
| LastSeen := formatTime(format="%e %b %Y %r", field=LastSeenEpoch, locale=en_UAE, timezone="Asia/Dubai")
| sort(SeverityTier, order=asc, limit=max)
| select([FirstSeen, LastSeen, HuntLogic, SeverityTier, DeviceCount, EventCount, ComputerName, UserName, ProcessTree, HuntObject])
