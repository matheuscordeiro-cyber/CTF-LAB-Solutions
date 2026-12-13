rule LAB_Indicador_textual_de_triagem {
    meta:
        description = "Marcador genérico para revisão estática; não classifica malware"
        author = "Matheus Cordeiro"
        version = "1.0"
        date = "2026-12-03"
        tlp = "WHITE"
        category = "triage"
    strings:
        $a = "powershell" ascii wide nocase
    condition:
        $a
}

rule LAB_Shellcode_Indicators {
    meta:
        description = "Detecta indicadores comuns de shellcode em arquivos/binários"
        author = "Matheus Cordeiro"
        version = "1.0"
        date = "2026-12-03"
        tlp = "WHITE"
        category = "exploitation"
    strings:
        $x86_nops = { 90 90 90 90 90 90 90 90 90 90 }
        $x64_nops = { 90 90 90 90 90 90 90 90 90 90 }
        $execve_linux_x86 = { 31 c0 50 68 2f 2f 73 68 68 2f 62 69 6e 89 e3 50 53 89 e1 b0 0b cd 80 }
        $execve_linux_x64 = { 48 31 f6 56 48 bf 2f 2f 73 68 68 2f 62 69 6e 57 54 5f 6a 3b 58 0f 05 }
        $windows_exec = "WinExec" ascii wide
        $shell32_dll = "shell32.dll" ascii wide nocase
        $kernel32_dll = "kernel32.dll" ascii wide nocase
        $cmd_exe = "cmd.exe" ascii wide nocase
        $powershell_exe = "powershell.exe" ascii wide nocase
    condition:
        filesize < 1MB and (any of ($x86_nops, $x64_nops, $execve_linux_x86, $execve_linux_x64) or 3 of ($windows_exec, $shell32_dll, $kernel32_dll, $cmd_exe, $powershell_exe))
}

rule LAB_Suspicious_Script_Patterns {
    meta:
        description = "Padrões suspeitos em scripts (PowerShell, Bash, Python, etc.)"
        author = "Matheus Cordeiro"
        version = "1.0"
        date = "2026-12-03"
        tlp = "WHITE"
        category = "script_analysis"
    strings:
        $ps_encoded = "FromBase64String" ascii wide nocase
        $ps_iex = "Invoke-Expression" ascii wide nocase
        $ps_iex_alias = "iex" ascii wide nocase
        $ps_bypass = "-ExecutionPolicy Bypass" ascii wide nocase
        $ps_hidden = "-WindowStyle Hidden" ascii wide nocase
        $ps_download = "DownloadString" ascii wide nocase
        $ps_downloadfile = "DownloadFile" ascii wide nocase
        $ps_webclient = "System.Net.WebClient" ascii wide nocase
        $ps_http = "http://" ascii wide nocase
        $ps_https = "https://" ascii wide nocase
        $bash_curl = "curl" ascii nocase
        $bash_wget = "wget" ascii nocase
        $bash_base64 = "base64 -d" ascii nocase
        $bash_sh = "/bin/sh" ascii nocase
        $bash_bash = "/bin/bash" ascii nocase
        $py_eval = "eval(" ascii nocase
        $py_exec = "exec(" ascii nocase
        $py_compile = "compile(" ascii nocase
        $py_import_os = "import os" ascii nocase
        $py_subprocess = "subprocess" ascii nocase
    condition:
        filesize < 500KB and (2 of ($ps_*) or 2 of ($bash_*) or 2 of ($py_*))
}

rule LAB_Persistence_Indicators {
    meta:
        description = "Indicadores de mecanismos de persistência comuns"
        author = "Matheus Cordeiro"
        version = "1.0"
        date = "2026-12-03"
        tlp = "WHITE"
        category = "persistence"
    strings:
        $reg_run = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $reg_runonce = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii wide nocase
        $reg_run_lm = "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $scheduled_task = "schtasks" ascii wide nocase
        $cron_tab = "crontab" ascii nocase
        $cron_d = "/etc/cron.d/" ascii nocase
        $systemd_service = "/etc/systemd/system/" ascii nocase
        $startup_folder = "Startup" ascii wide nocase
        $wmi_event = "WMI" ascii wide nocase
        $wmi_consumer = "__EventFilter" ascii wide nocase
        $service_create = "sc create" ascii wide nocase
    condition:
        filesize < 500KB and 2 of them
}

rule LAB_Credential_Access_Indicators {
    meta:
        description = "Indicadores de acesso a credenciais e dumping"
        author = "Matheus Cordeiro"
        version = "1.0"
        date = "2026-12-03"
        tlp = "WHITE"
        category = "credential_access"
    strings:
        $mimikatz = "mimikatz" ascii wide nocase
        $sekurlsa = "sekurlsa" ascii wide nocase
        $lsadump = "lsadump" ascii wide nocase
        $procdump = "procdump" ascii wide nocase
        $lsass = "lsass.exe" ascii wide nocase
        $sam_dump = "SAM" ascii wide nocase
        $ntds_dit = "ntds.dit" ascii wide nocase
        $gpp_password = "cpassword" ascii wide nocase
        $vault_cmd = "vaultcmd" ascii wide nocase
        $credman = "credman" ascii wide nocase
        $sharpdump = "SharpDump" ascii wide nocase
        $rubeus = "Rubeus" ascii wide nocase
    condition:
        filesize < 500KB and any of them
}

rule LAB_Network_Recon_Indicators {
    meta:
        description = "Indicadores de reconhecimento de rede"
        author = "Matheus Cordeiro"
        version = "1.0"
        date = "2026-12-03"
        tlp = "WHITE"
        category = "reconnaissance"
    strings:
        $nmap = "nmap" ascii wide nocase
        $masscan = "masscan" ascii wide nocase
        $zmap = "zmap" ascii wide nocase
        $arp_scan = "arp-scan" ascii wide nocase
        $nbtscan = "nbtscan" ascii wide nocase
        $enum4linux = "enum4linux" ascii wide nocase
        $smbclient = "smbclient" ascii wide nocase
        $rpcinfo = "rpcinfo" ascii wide nocase
        $snmpwalk = "snmpwalk" ascii wide nocase
        $ldapsearch = "ldapsearch" ascii wide nocase
        $dnsrecon = "dnsrecon" ascii wide nocase
        $fierce = "fierce" ascii wide nocase
    condition:
        filesize < 500KB and any of them
}

rule LAB_Web_Shell_Indicators {
    meta:
        description = "Indicadores comuns de web shells (PHP, ASP, JSP, ASPX)"
        author = "Matheus Cordeiro"
        version = "1.0"
        date = "2026-12-03"
        tlp = "WHITE"
        category = "web_shell"
    strings:
        $php_eval = "eval(" ascii nocase
        $php_assert = "assert(" ascii nocase
        $php_system = "system(" ascii nocase
        $php_shell_exec = "shell_exec(" ascii nocase
        $php_exec = "exec(" ascii nocase
        $php_passthru = "passthru(" ascii nocase
        $php_proc_open = "proc_open(" ascii nocase
        $php_base64_decode = "base64_decode(" ascii nocase
        $php_gzinflate = "gzinflate(" ascii nocase
        $php_str_rot13 = "str_rot13(" ascii nocase
        $php_create_function = "create_function(" ascii nocase
        $asp_execute = "Execute(" ascii nocase
        $asp_eval = "Eval(" ascii nocase
        $jsp_runtime = "java.lang.Runtime" ascii nocase
        $jsp_getruntime = "getRuntime()" ascii nocase
        $jsp_exec = "exec(" ascii nocase
        $aspx_process = "System.Diagnostics.Process" ascii nocase
        $aspx_start = "Start(" ascii nocase
    condition:
        filesize < 500KB and 3 of them
}
