// Texts that are rare in honest files, and common in malware. Each rule was measured, see the README.
//
// peek looks only for the first place of each text. So a condition must not count with #, because
// this would be wrong without an error. A test looks for this.

rule delete_backups {
    meta:
        description = "commands that delete the backups of Windows"
        technique = "T1490"
    strings:
        $vssadmin = "delete shadows /" ascii wide nocase
        $wmic = "shadowcopy delete" ascii wide nocase
        $wbadmin = /wbadmin(\.exe)? delete (catalog|backup|systemstatebackup)/ ascii wide nocase
        $bcdedit = "recoveryenabled no" ascii wide nocase
    condition:
        any of them
}

rule disable_defender {
    meta:
        description = "commands that switch off Microsoft Defender"
        technique = "T1685"
    strings:
        $setting = "DisableRealtimeMonitoring" ascii wide nocase
        $policy = "DisableAntiSpyware" ascii wide nocase
        $folder = "MpPreference -ExclusionPath" ascii wide nocase
        $service = /(net|sc)(\.exe)? stop "?windefend/ ascii wide nocase
    condition:
        any of them
}

rule clear_logs {
    meta:
        description = "commands that delete the event logs of Windows"
        technique = "T1685.005"
    strings:
        $program = /wevtutil(\.exe)? (cl|clear-log) / ascii wide nocase
        $powershell = "Clear-EventLog" ascii wide nocase
    condition:
        any of them
}

rule hidden_powershell {
    meta:
        description = "PowerShell that hides its window or its commands"
        technique = "T1059.001"
    strings:
        $name = "powershell" ascii wide nocase
        // PowerShell accepts every short form: -w, -win, -WindowStyle
        $window = / -w[a-z]{0,10} {1,4}hidden/ ascii wide nocase
        $encoded = / -e(nc|ncodedcommand)? {1,4}[a-z0-9+\/]{20}/ ascii wide nocase
    condition:
        $name and any of ($window, $encoded)
}

rule skip_question {
    meta:
        description = "registry keys that start a program as administrator without a question"
        technique = "T1548.002"
    strings:
        $key = /(ms-settings|mscfile)\\{1,2}shell\\{1,2}open\\{1,2}command/ ascii wide nocase
    condition:
        $key
}

rule sandbox_check {
    meta:
        description = "names of virtual machines, sandboxes or tools of an analyst"
        technique = "T1497.001"
    strings:
        $machine1 = "VBoxGuest" ascii wide nocase
        $machine2 = "VBoxMouse" ascii wide nocase
        $machine3 = "VBoxService" ascii wide nocase
        $machine4 = "vmtoolsd" ascii wide nocase
        $machine5 = "vmhgfs" ascii wide nocase
        $machine6 = "vmmouse" ascii wide nocase
        $machine7 = "SbieDll" ascii wide nocase
        $tool1 = "ollydbg" ascii wide nocase
        $tool2 = "x64dbg" ascii wide nocase
        $tool3 = "procmon" ascii wide nocase
        $tool4 = "wireshark" ascii wide nocase
        $tool5 = "processhacker" ascii wide nocase
        $tool6 = "fiddler" ascii wide nocase
    condition:
        2 of ($machine*) or 3 of ($tool*)
}

rule saved_passwords {
    meta:
        description = "the places where browsers keep passwords"
        technique = "T1555.003"
    strings:
        $chrome_file = "Login Data" ascii wide
        $chrome_column = "password_value" ascii wide
        $firefox_file = "logins.json" ascii wide
        $firefox_key = "key4.db" ascii wide
    condition:
        all of ($chrome*) or all of ($firefox*)
}

rule dump_passwords {
    meta:
        description = "commands that read the passwords of Windows from the memory"
        technique = "T1003.001"
    strings:
        $mimikatz = "sekurlsa::" ascii wide nocase
        $file = "lsass.dmp" ascii wide nocase
        $library = /comsvcs(\.dll)?,? {0,4}(minidump|#\+?24)/ ascii wide nocase
        $procdump = "-ma lsass" ascii wide nocase
    condition:
        any of them
}

rule memory_loader {
    meta:
        description = "a reflective loader, which starts a library in the memory without a file"
        technique = "T1620"
    strings:
        $function = "ReflectiveLoader" ascii wide
        $script = "ReflectivePEInjection" ascii wide nocase
    condition:
        any of them
}

rule ransom_note {
    meta:
        description = "a letter that wants money for encrypted files"
        technique = "T1486"
    strings:
        $files1 = "files have been encrypted" ascii wide nocase
        $files2 = "files are encrypted" ascii wide nocase
        $files3 = "files were encrypted" ascii wide nocase
        $money1 = "bitcoin" ascii wide nocase
        $money2 = ".onion" ascii wide nocase
        $money3 = "decryptor" ascii wide nocase
    condition:
        any of ($files*) and any of ($money*)
}

rule crypto_miner {
    meta:
        description = "the address of a pool for mining cryptocurrency"
        technique = "T1496.001"
    strings:
        $address = /stratum[12]?\+(tcp|ssl|tls|udp):\/\/[\w%$\[{]/ ascii wide nocase
    condition:
        $address
}

rule chat_key {
    meta:
        description = "an address with a key, to send data into a chat"
        technique = "T1567"
    strings:
        $discord = /discord(app)?\.com\/api\/webhooks\/\d{17,20}\// ascii wide nocase
        $telegram = /api\.telegram\.org\/bot\d{8,10}:/ ascii wide nocase
    condition:
        any of them
}

rule network_shell {
    meta:
        description = "a command that gives a shell to another computer"
        technique = "T1059.004"
    strings:
        $bash = /\/dev\/(tcp|udp)\/[\w.${}-]{1,60}\/[\d$]/ ascii wide
        $netcat = /(nc|ncat|netcat) [^\r\n]{0,60}-e {0,4}\/bin\/(ba|da|z)?sh/ ascii wide
    condition:
        any of them
}

rule web_shell {
    meta:
        description = "a web page that runs what a visitor sends"
        technique = "T1505.003"
    strings:
        $php = /(eval|assert|system|exec|passthru|popen) {0,4}\( {0,4}(base64_decode {0,4}\( {0,4})?@?\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $asp = /(eval|execute)[ (]{1,4}request(\.form|\.item)?[(\[]"/ nocase
    condition:
        any of them
}

rule encoded_program {
    meta:
        description = "another Windows program that is hidden with XOR or Base64"
        technique = "T1027.013"
    strings:
        // Nearly every Windows program begins with this text, so it is easy to find again.
        $xor = "This program cannot be run in DOS mode" xor(1-255)
        $base64 = "This program cannot be run in DOS mode" base64 base64wide
        // Base64 often has a line break after 64 letters, and this is in the middle of the text. So
        // these are the first bytes of a program from Microsoft or GNU compilers, and from Delphi.
        $start = "TVqQAAMAAAAEAAAA" ascii wide
        $start_delphi = "TVpQAAIAAAAEAA8A" ascii wide
    condition:
        any of them
}

rule upx {
    meta:
        description = "the marks of UPX, a program that packs other programs"
        technique = "T1027.002"
    strings:
        $mark = "UPX!"
    condition:
        $mark in (0..2048)
}
