#pragma once
// HoneyPot - faithful port of V1 startHoneypot()/handleHoneypotClient(): a fake
// Telnet (port 23) service that greets a fake Ubuntu login, captures the typed
// username/password + every command to SD (/evil/honeypot_logs.txt) and to a
// 4-line on-screen scroller, and emulates a believable shell. Device-agnostic:
// ctx.display + Storage; networking via WiFiServer/WiFiClient on the STA stack.
//
// Fidelity: the fake-shell command responses reproduce V1's full set (login
// banner, pwd/whoami/uname/hostname/uptime/free/df/ps/top, per-directory ls -l,
// cd with prompt tracking, file ops cp/mv/rm/chmod/chown/mkdir/rmdir/touch, cat
// with planted secrets, net/service/package/priv-esc/misc commands and the
// "command not found" fallback). Each captured command is also POSTed to the
// configured Discord webhook (config key "discordWebhookURL"), as in V1.
#include <Arduino.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/board.h"   // board().input: refresh input inside the blocking client loop so BACK interrupts (V1 cardUpdate()+kp)
#include "../../core/theme.h"   // waitMsg colors for the "Honeypot stopped." screen (V1 waitAndReturnToMenu)
#include "../../core/layout.h"

namespace evil {

class HoneypotModule : public Module {
 public:
  const char* name() const override { return "HoneyPot"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 24; }

  bool enter(Context& ctx) override {
    ctx.display.beginBuffer(8);   // flicker-free live redraw (off-screen canvas)
    radio().acquire(Radio::WIFI);
    for (int i = 0; i < MAX_LOG; ++i) logBuf_[i] = "";
    logIdx_ = 0;
    webhook_ = storage().cfgStr("discordWebhookURL", "");   // V1: POST each command here
    // The honeypot must sit on a network to receive clients. Connect STA to the
    // saved creds (V1 relied on a prior "Connect to network"); error if unset.
    String ssid = storage().cfgStr("wifi_ssid", "");
    String pass = storage().cfgStr("wifi_pass", "");
    connected_ = false;
    if (ssid.length()) {
      wifiJoin(ssid.c_str(), pass.c_str());
      uint32_t t0 = millis();
      while (WiFi.status() != WL_CONNECTED && millis() - t0 < 10000) delay(150);
      connected_ = WiFi.status() == WL_CONNECTED;
    }
    Display& d = ctx.display;
    d.clear(color::Black);
    // V1: setTextColor(menuTextUnFocusedColor) — theme-configurable, not hardcoded White.
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    if (!connected_) {
      d.text(lay::px(d, 5), lay::px(d, 20), "No WiFi creds / link.");
      d.text(lay::px(d, 5), lay::px(d, 44), "Set SSID+Pass in config,");
      d.text(lay::px(d, 5), lay::px(d, 60), "connect, then retry.");
      d.flush();
      return true;  // stays until BACK
    }
    server_ = new WiFiServer(23);
    server_->begin();
    Serial.println("Fake Telnet service started on port 23");   // V1 startHoneypot banner
    // V1 start screen prints exactly two lines (cursor 5,5 + println auto-advance,
    // one font height apart at size 1.5), no IP line.
    d.text(lay::px(d, 5), lay::px(d, 5), "Honeypot Started !");
    d.text(lay::px(d, 5), lay::px(d, 5) + d.fontHeight(), "Waiting interaction...");
    d.flush();
    return true;
  }

  Tick loop(Context& ctx) override {
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (!connected_ || !server_) return Tick::CONTINUE;
    WiFiClient client = server_->available();
    if (client) handleClient(ctx, client);
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    ctx.display.endBuffer();
    // V1 startHoneypot exit: honeypotServer.stop() then waitAndReturnToMenu("Honeypot
    // stopped.") (ino:21049-21051). Show the centered message, hold 1500ms, then tear
    // down. (The STA link / radio teardown below is the V2 arbiter architecture; V1
    // left WiFi up because the connection was a persistent global, which V2 has not.)
    if (server_) { server_->stop(); delete server_; server_ = nullptr; }
    waitMsg(ctx, "Honeypot stopped.");
    radio().release();   // keep the STA link; the arbiter decides teardown
  }

 private:
  static constexpr int MAX_LOG = 4;

  // V1 waitAndReturnToMenu(message) (ino:7988-8044): clear, size 1.5, menuTextUnfoc,
  // message centered (charWidth 10, 12px line), held a fixed 1500ms, then drawMenu().
  void waitMsg(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    int startX = (W - (int)strlen(msg) * lay::px(d, 10)) / 2;   // V1 charWidth = 10
    if (startX < 0) startX = 0;
    int startY = (H - lay::px(d, 12)) / 2;                        // V1: single line, 12px tall
    d.text(startX, startY, msg);
    d.flush();
    delay(1500);                                      // V1: 1.5s hold then drawMenu()
  }

  void logCmd(Context& ctx, const String& ip, const String& cmd) {
    storage().appendLine("/evil/honeypot_logs.txt",
                         "[" + String(millis()) + "] IP: " + ip + " - Command: " + cmd);
    // V1 logHoneypotCommand serial: a 4-line dashed block per captured command.
    Serial.println(F("------------------"));
    Serial.println("IP: " + ip);
    Serial.println("Command: " + cmd);
    Serial.println(F("------------------"));
    logBuf_[logIdx_] = "IP: " + ip + "\n" + cmd + "\n------------------";
    logIdx_ = (logIdx_ + 1) % MAX_LOG;
    redraw(ctx);
    // V1: POST each captured command to the configured Discord webhook.
    if (WiFi.status() == WL_CONNECTED && webhook_.length() > 0) {
      HTTPClient http;
      http.begin(webhook_);
      http.addHeader("Content-Type", "application/json");
      String jsonPayload = "{\"content\":\"\xF0\x9F\x93\xA1 **Honeypot Alert**\\n\xF0\x9F\x94\x8D IP: " + ip +
                           "\\n\xF0\x9F\x92\xBB Command: `" + cmd +
                           "`\\n_____________________________________________\"}";
      int code = http.POST(jsonPayload);
      if (code > 0) Serial.println(F("Discord webhook sent !"));
      else Serial.println("Discord webhook send error: " + String(code));
      http.end();
    }
  }

  void redraw(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    // V1: setTextColor(menuTextUnFocusedColor), setCursor(5,5), println auto-advance
    // (one font height per line at size 1.5), not a hardcoded 16px step.
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    const int lh = d.fontHeight();
    int y = lay::px(d, 5);
    for (int i = 0; i < MAX_LOG; ++i) {
      int idx = (logIdx_ + i) % MAX_LOG;
      if (logBuf_[idx].length()) {
        // println-style: split on newlines
        String s = logBuf_[idx]; int p;
        while ((p = s.indexOf('\n')) >= 0) { d.text(lay::px(d, 5), y, s.substring(0, p).c_str()); y += lh; s = s.substring(p + 1); }
        d.text(lay::px(d, 5), y, s.c_str()); y += lh;
      }
    }
    d.flush();
  }

  // Read until '\n' (CR ignored, no echo). V1 spun with no timeout, which hangs the
  // device (and trips the task WDT) on a client that connects and sends nothing.
  // Bounded by an idle timeout + yield; '\x01' sentinel on timeout/disconnect so the
  // caller drops the session instead of looping on an empty line.
  String readLine(WiFiClient& c) {
    String line = "";
    uint32_t last = millis();
    while (c.connected()) {
      if (c.available()) { char ch = c.read(); if (ch == '\r') continue; if (ch == '\n') break; line += ch; last = millis(); if (line.length() > 512) break; }
      else { if (millis() - last > 15000) return String("\x01"); delay(2); }
    }
    if (!c.connected() && line.length() == 0) return String("\x01");
    return line;
  }

  void handleClient(Context& ctx, WiFiClient& client) {
    String ip = client.remoteIP().toString();
    client.print("\r\nlogin: ");
    String user = readLine(client); if (user == "\x01") return; logCmd(ctx, ip, "LOGIN username: " + user);
    client.print("Password: ");
    String pass = readLine(client); if (pass == "\x01") return; logCmd(ctx, ip, "LOGIN password: " + pass);

    client.println("\r\nWelcome to Ubuntu 20.04.5 LTS (GNU/Linux 5.4.0-109-generic x86_64)");
    client.println(" * Documentation:  https://help.ubuntu.com");
    client.println(" * Management:     https://landscape.canonical.com");
    client.println(" * Support:        https://ubuntu.com/advantage\r\n");

    // V1 handleHoneypotClient fake shell: per-directory ls, cat with planted
    // secrets, top, file ops (cp/mv/rm/chmod/chown/mkdir/touch), net & service
    // commands. Ported faithfully from EvilCardputer-v-1-5-9.ino.
    String cwd = "/home/pi";
    String prompt = "pi@ubuntu:~$ ";
    while (client.connected()) {
      // V1 shell loop calls cardUpdate() every iteration and tests kp(KEY_BACKSPACE)
      // (loop cond 'client.connected() || !kp(KEY_BACKSPACE)') so BACK can break out of
      // an active session. ctx.nav is stale inside this blocking loop, so poll the
      // input directly each iteration like the other V2 blocking loops (ldap/cctv).
      if (board().input) { board().input->update(); if (board().input->next() == Nav::BACK) break; }
      client.print(prompt);
      String command = readLine(client); if (command == "\x01") break; command.trim();
      logCmd(ctx, ip, command);

      // 1. Exit commands
      if (command.equalsIgnoreCase("exit") || command.equalsIgnoreCase("logout")) { client.println("Goodbye."); break; }

      // 2. Classic commands
      else if (command.equals("pwd")) client.println(cwd);
      else if (command.equals("whoami")) client.println("pi");
      else if (command.equals("uname -a")) client.println("Linux ubuntu 5.4.0-109-generic #123-Ubuntu SMP x86_64 GNU/Linux");
      else if (command.equals("hostname")) client.println("ubuntu");
      else if (command.equals("uptime")) client.println(" 12:15:01 up 1:15,  2 users,  load average: 0.00, 0.03, 0.00");
      else if (command.equals("free -h")) {
        client.println("              total        used        free      shared  buff/cache   available");
        client.println("Mem:          1000M        200M        600M         10M        200M        700M");
        client.println("Swap:         1024M          0B       1024M");
      }
      else if (command.equals("df -h")) {
        client.println("Filesystem      Size  Used Avail Use% Mounted on");
        client.println("/dev/sda1        50G   15G   33G  31% /");
        client.println("tmpfs           100M  1.2M   99M   2% /run");
        client.println("tmpfs           500M     0  500M   0% /dev/shm");
      }
      else if (command.equals("ps aux")) {
        client.println("USER       PID  %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND");
        client.println("root         1   0.0  0.1  22564  1124 ?        Ss   12:00   0:01 /sbin/init");
        client.println("root       539   0.0  0.3  46896  3452 ?        Ss   12:00   0:00 /lib/systemd/systemd-journald");
        client.println("pi        1303   0.0  0.2  10820  2220 pts/0    Ss+  12:05   0:00 bash");
        client.println("pi        1304   0.0  0.2  10820  2152 pts/1    Ss+  12:06   0:00 bash");
      }
      else if (command.equals("top")) {
        client.println("top - 12:10:11 up  1:10,  2 users,  load average: 0.01, 0.05, 0.00");
        client.println("Tasks:  93 total,   1 running,  92 sleeping,   0 stopped,   0 zombie");
        client.println("%Cpu(s):  0.0 us,  0.2 sy,  0.0 ni, 99.7 id,  0.1 wa,  0.0 hi,  0.0 si,  0.0 st");
        client.println("MiB Mem :   1000.0 total,    600.0 free,    200.0 used,    200.0 buff/cache");
        client.println("MiB Swap:   1024.0 total,   1024.0 free,      0.0 used.    700.0 avail Mem");
        client.println("");
        client.println("  PID USER      PR  NI    VIRT    RES    SHR S  %CPU %MEM     TIME+ COMMAND");
        client.println(" 1303 pi        20   0   10820   2220   2168 S   0.0  0.2   0:00.03 bash");
        client.println(" 1304 pi        20   0   10820   2152   2096 S   0.0  0.2   0:00.01 bash");
      }

      // 3. Navigation and file listing (per-directory ls, -l aware)
      else if (command.startsWith("ls")) {
        bool longListing = (command.indexOf("-l") >= 0);
        if (cwd.equals("/home/pi")) {
          if (longListing) {
            client.println("total 20");
            client.println("drwxr-xr-x  2 pi  pi  4096 Jan  1 12:00 Documents");
            client.println("drwxr-xr-x  2 pi  pi  4096 Jan  1 12:00 Downloads");
            client.println("-rw-r--r--  1 pi  pi   220 Jan  1 12:00 .bashrc");
            client.println("-rw-r--r--  1 pi  pi  3523 Jan  1 12:00 .profile");
            client.println("-rw-r--r--  1 pi  pi    50 Jan  1 12:00 secrets.txt");
          } else client.println("Documents  Downloads  .bashrc  .profile  secrets.txt");
        }
        else if (cwd.equals("/home/pi/Documents")) {
          if (longListing) {
            client.println("total 16");
            client.println("-rw-r--r--  1 pi  pi   80 Jan  1 12:00 mysql_credentials.txt");
            client.println("-rw-r--r--  1 pi  pi  120 Jan  1 12:00 password_list.txt");
            client.println("-rw-r--r--  1 pi  pi  600 Jan  1 12:00 financial_report_2023.xlsx");
            client.println("-rw-r--r--  1 pi  pi   20 Jan  1 12:00 readme.md");
          } else client.println("mysql_credentials.txt  password_list.txt  financial_report_2023.xlsx  readme.md");
        }
        else if (cwd.equals("/home/pi/Downloads")) {
          if (longListing) {
            client.println("total 8");
            client.println("-rw-r--r--  1 pi  pi  102 Jan  1 12:00 malware.sh");
            client.println("-rw-r--r--  1 pi  pi  250 Jan  1 12:00 helpful_script.py");
          } else client.println("malware.sh  helpful_script.py");
        }
        else if (cwd.equals("/home")) {
          if (longListing) { client.println("total 8"); client.println("drw-r--r--  1 pi  pi  102 Jan  1 12:00 pi"); }
          else client.println("pi");
        }
        else if (cwd.equals("/")) {
          if (longListing) { client.println("total 8"); client.println("drw-r--r--  1 pi  pi  102 Jan  1 12:00 home"); }
          else client.println("home");
        }
        else client.println("No files found.");
      }
      else if (command.startsWith("cd ")) {
        String newDir = command.substring(3); newDir.trim();
        if (newDir.equals("..")) {
          if (cwd.equals("/home/pi")) { cwd = "/home"; prompt = "pi@ubuntu:/home$ "; }
          else if (cwd.equals("/home")) { cwd = "/"; prompt = "pi@ubuntu:/$ "; }
          else if (cwd.equals("/")) client.println("bash: cd: ..: No such file or directory");
          else client.println("bash: cd: ..: No such file or directory");
        }
        else if (newDir.equals("/") || newDir.equals("~")) {
          cwd = (newDir.equals("~")) ? "/home/pi" : "/";
          prompt = (newDir.equals("~")) ? "pi@ubuntu:~$ " : "pi@ubuntu:/$ ";
        }
        else if (newDir.equals("home") && cwd.equals("/")) { cwd = "/home"; prompt = "pi@ubuntu:/home$ "; }
        else if (newDir.equals("pi") && cwd.equals("/home")) { cwd = "/home/pi"; prompt = "pi@ubuntu:~$ "; }
        else if (newDir.equals("Documents") && cwd.equals("/home/pi")) { cwd = "/home/pi/Documents"; prompt = "pi@ubuntu:~/Documents$ "; }
        else if (newDir.equals("Downloads") && cwd.equals("/home/pi")) { cwd = "/home/pi/Downloads"; prompt = "pi@ubuntu:~/Downloads$ "; }
        else {
          if (newDir.startsWith("/home/pi/")) {
            if (newDir.equals("/home/pi/Documents")) { cwd = "/home/pi/Documents"; prompt = "pi@ubuntu:~/Documents$ "; }
            else if (newDir.equals("/home/pi/Downloads")) { cwd = "/home/pi/Downloads"; prompt = "pi@ubuntu:~/Downloads$ "; }
            else client.println("bash: cd: " + newDir + ": No such file or directory");
          } else if (newDir.startsWith("/home/")) { cwd = "/home"; prompt = "pi@ubuntu:/home$ "; }
          else client.println("bash: cd: " + newDir + ": No such file or directory");
        }
      }
      else if (command.startsWith("mkdir ")) { String n = command.substring(6); n.trim(); client.println("Directory '" + n + "' created."); }
      else if (command.startsWith("rmdir ")) { String n = command.substring(6); n.trim(); client.println("Directory '" + n + "' removed."); }
      else if (command.startsWith("rm ")) client.println("File removed successfully.");
      else if (command.startsWith("mv ") || command.startsWith("cp ")) client.println("Operation completed successfully.");
      else if (command.startsWith("chmod ")) client.println("Permissions changed.");
      else if (command.startsWith("chown ")) client.println("Ownership changed.");
      else if (command.startsWith("touch ")) { String n = command.substring(6); n.trim(); client.println("File '" + n + "' created or timestamp updated."); }

      // 4. File reading (cat) with planted secrets
      else if (command.startsWith("cat ")) {
        String fileName = command.substring(4); fileName.trim();
        if (fileName == "/etc/passwd") {
          client.println("root:x:0:0:root:/root:/bin/bash");
          client.println("daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin");
          client.println("bin:x:2:2:bin:/bin:/usr/sbin/nologin");
          client.println("sys:x:3:3:sys:/dev:/usr/sbin/nologin");
          client.println("pi:x:1000:1000:,,,:/home/pi:/bin/bash");
        }
        else if (fileName == "/etc/shadow") {
          client.println("root:*:18948:0:99999:7:::");
          client.println("daemon:*:18948:0:99999:7:::");
          client.println("bin:*:18948:0:99999:7:::");
          client.println("sys:*:18948:0:99999:7:::");
          client.println("pi:$6$randomsalt$somehashedpassword:18948:0:99999:7:::");
        }
        else {
          String fullPath = fileName;
          if (!fileName.startsWith("/")) fullPath = cwd + "/" + fileName;
          if (fullPath == "/home/pi/secrets.txt") {
            client.println("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7NGGYUNGGYD");
            client.println("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYNGGYUNGGYD");
          }
          else if (fullPath == "/home/pi/Documents/mysql_credentials.txt") {
            client.println("host=localhost");
            client.println("user=admin");
            client.println("password=My5up3rP@ss");
            client.println("database=production_db");
          }
          else if (fullPath == "/home/pi/Documents/password_list.txt") {
            client.println("facebook:  fbpass123");
            client.println("gmail:     gmPass!0");
            client.println("twitter:   tw_pass_2025");
          }
          else if (fullPath == "/home/pi/Documents/financial_report_2023.xlsx") {
            client.println("This appears to be a binary file (Excel).");
            client.println(" PK\003\004... (truncated) ...");
          }
          else if (fullPath == "/home/pi/Documents/readme.md") {
            client.println("# README");
            client.println("This is a sample markdown file. Nothing special here.");
          }
          else if (fullPath == "/home/pi/Downloads/malware.sh") {
            client.println("#!/bin/bash");
            client.println("echo 'Running malware...'");
            client.println("rm -rf / --no-preserve-root");
          }
          else if (fullPath == "/home/pi/Downloads/helpful_script.py") {
            client.println("#!/usr/bin/env python3");
            client.println("print('Just a helpful script.')");
          }
          else client.println("cat: " + fileName + ": No such file or directory");
        }
      }

      // 5. Network commands
      else if (command.equals("ifconfig")) {
        client.println("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500");
        client.println("        inet 192.168.1.10  netmask 255.255.255.0  broadcast 192.168.1.255");
        client.println("        inet6 fe80::d6be:d9ff:fe1b:220c  prefixlen 64  scopeid 0x20<link>");
        client.println("        RX packets 1243  bytes 234567 (234.5 KB)");
        client.println("        TX packets 981   bytes 123456 (123.4 KB)");
      }
      else if (command.equals("ip addr")) {
        client.println("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000");
        client.println("    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00");
        client.println("    inet 127.0.0.1/8 scope host lo");
        client.println("    inet6 ::1/128 scope host ");
        client.println("2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000");
        client.println("    link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff");
        client.println("    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0");
      }
      else if (command.startsWith("ping ")) {
        String target = command.substring(5);
        client.println("PING " + target + " (1.2.3.4) 56(84) bytes of data.");
        client.println("64 bytes from 1.2.3.4: icmp_seq=1 ttl=64 time=0.042 ms");
        client.println("64 bytes from 1.2.3.4: icmp_seq=2 ttl=64 time=0.043 ms");
        client.println("--- " + target + " ping statistics ---");
        client.println("2 packets transmitted, 2 received, 0% packet loss, time 1ms");
      }
      else if (command.equals("netstat -an")) {
        client.println("Active Internet connections (servers and established)");
        client.println("Proto Recv-Q Send-Q Local Address           Foreign Address         State");
        client.println("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN");
        client.println("tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN");
        client.println("tcp        0      0 192.168.1.10:23         192.168.1.100:54321     ESTABLISHED");
      }
      else if (command.startsWith("wget ") || command.startsWith("curl ")) {
        String url = command.substring(command.indexOf(" ") + 1);
        client.println("Connecting to " + url + "...");
        client.println("HTTP request sent, awaiting response... 200 OK");
        client.println("Length: 1024 (1.0K) [text/html]");
        client.println("Saving to: \xE2\x80\x98index.html\xE2\x80\x99");  // V1 typographic quotes 'index.html'
        client.println("index.html         100%[==========>]  1.00K  --.-KB/s    in 0s");
        client.println("Download completed.");
      }

      // 6. Service / package commands
      else if (command.startsWith("apt-get ")) {
        if (command.indexOf("update") >= 0) {
          client.println("Get:1 http://archive.ubuntu.com/ubuntu focal InRelease [265 kB]");
          client.println("Get:2 http://archive.ubuntu.com/ubuntu focal-updates InRelease [114 kB]");
          client.println("Reading package lists... Done");
        } else if (command.indexOf("install") >= 0) {
          client.println("Reading package lists... Done");
          client.println("Building dependency tree");
          client.println("Reading state information... Done");
          client.println("The following NEW packages will be installed:");
          client.println("  <some-package>");
          client.println("0 upgraded, 1 newly installed, 0 to remove and 5 not upgraded.");
          client.println("Need to get 0 B/123 kB of archives.");
          client.println("After this operation, 345 kB of additional disk space will be used.");
          client.println("Selecting previously unselected package <some-package>.");
          client.println("(Reading database ... 45% )");
          client.println("Unpacking <some-package> (from <some-package>.deb) ...");
          client.println("Setting up <some-package> ...");
          client.println("Processing triggers for man-db (2.9.1-1) ...");
        } else client.println("E: Invalid operation " + command.substring(7));
      }
      else if (command.startsWith("service ")) {
        if (command.indexOf("start") >= 0) { client.println("Starting service " + command.substring(8) + "..."); client.println("Service started."); }
        else if (command.indexOf("stop") >= 0) { client.println("Stopping service " + command.substring(8) + "..."); client.println("Service stopped."); }
        else if (command.indexOf("restart") >= 0) { client.println("Restarting service " + command.substring(8) + "..."); client.println("Service restarted."); }
        else if (command.indexOf("status") >= 0) client.println(command.substring(8) + " is running.");
        else client.println("Usage: service <service> {start|stop|restart|status}");
      }
      else if (command.startsWith("systemctl ")) {
        if (command.indexOf("start") >= 0) { client.println("Systemd: Starting service..."); client.println("Done."); }
        else if (command.indexOf("stop") >= 0) { client.println("Systemd: Stopping service..."); client.println("Done."); }
        else if (command.indexOf("restart") >= 0) { client.println("Systemd: Restarting service..."); client.println("Done."); }
        else if (command.indexOf("status") >= 0) {
          client.println("\xE2\x97\x8F ssh.service - OpenBSD Secure Shell server");
          client.println("   Loaded: loaded (/lib/systemd/system/ssh.service; enabled; vendor preset: enabled)");
          client.println("   Active: active (running) since Wed 2025-01-23 12:00:00 UTC; 1h 4min ago");
          client.println(" Main PID: 600 (sshd)");
          client.println("    Tasks: 1 (limit: 4915)");
          client.println("   CGroup: /system.slice/ssh.service");
        } else client.println("systemctl: command not recognized or incomplete arguments.");
      }

      // 7. Privilege escalation
      else if (command.startsWith("sudo ")) {
        client.println("[sudo] password for pi: ");
        delay(1000);
        client.println("pi is not in the sudoers file.  This incident will be reported.");
      }

      // 8. Misc
      else if (command.equals("env")) {
        client.println("SHELL=/bin/bash");
        client.println("PWD=" + cwd);
        client.println("LOGNAME=pi");
        client.println("HOME=/home/pi");
        client.println("LANG=C.UTF-8");
      }
      else if (command.equals("set")) {
        client.println("BASH=/bin/bash");
        client.println("BASHOPTS=cmdhist:complete_fullquote:expand_aliases:extquote:force_fignore:histappend:interactive_comments:progcomp");
        client.println("PWD=" + cwd);
        client.println("HOME=/home/pi");
        client.println("LANG=C.UTF-8");
      }
      else if (command.equals("alias")) {
        client.println("alias ls='ls --color=auto'");
        client.println("alias ll='ls -alF'");
        client.println("alias l='ls -CF'");
      }
      else if (command.equals("history")) {
        client.println("    1  pwd");
        client.println("    2  ls -l");
        client.println("    3  whoami");
        client.println("    4  cat /etc/passwd");
        client.println("    5  sudo su");
      }
      else if (command.equals("iptables")) {
        client.println("Chain INPUT (policy ACCEPT)");
        client.println("target     prot opt source               destination         ");
        client.println("Chain FORWARD (policy ACCEPT)");
        client.println("target     prot opt source               destination         ");
        client.println("Chain OUTPUT (policy ACCEPT)");
        client.println("target     prot opt source               destination         ");
      }
      else if (command.equals("id")) client.println("uid=1000(pi) gid=1000(pi) groups=1000(pi)");
      else if (command.equals("lsb_release -a")) {
        client.println("Distributor ID: Ubuntu");
        client.println("Description:    Ubuntu 20.04.5 LTS");
        client.println("Release:        20.04");
        client.println("Codename:       focal");
      }
      else if (command.equals("cat /etc/issue")) client.println("Ubuntu 20.04.5 LTS \\n \\l");
      else if (command.equals("cat /proc/version")) client.println("Linux version 5.4.0-109-generic (buildd@lgw01-amd64-039) (gcc version 9.3.0, GNU ld version 2.34) #123-Ubuntu SMP");
      else if (command.equals("cat /proc/cpuinfo")) {
        client.println("processor   : 0");
        client.println("vendor_id   : GenuineIntel");
        client.println("cpu family  : 6");
        client.println("model       : 158");
        client.println("model name  : Intel(R) Core(TM) i7-8565U CPU @ 1.80GHz");
        client.println("stepping    : 10");
        client.println("microcode   : 0xca");
        client.println("cpu MHz     : 1992.000");
        client.println("cache size  : 8192 KB");
      }
      else if (command.equals("lscpu")) {
        client.println("Architecture:        x86_64");
        client.println("CPU op-mode(s):      32-bit, 64-bit");
        client.println("Byte Order:          Little Endian");
        client.println("CPU(s):              4");
        client.println("Vendor ID:           GenuineIntel");
        client.println("Model name:          Intel(R) Core(TM) i7-8565U CPU @ 1.80GHz");
        client.println("CPU MHz:             1992.000");
      }
      else if (command.equals("dmesg")) {
        client.println("[    0.000000] Booting Linux on physical CPU 0");
        client.println("[    0.123456] Linux version 5.4.0-109-generic (buildd@lgw01-amd64-039) (gcc version 9.3.0, GNU ld version 2.34) #123-Ubuntu SMP");
      }
      else if (command.equals("last")) {
        client.println("pi     pts/0        192.168.1.10    Wed Feb  3 12:00   still logged in");
        client.println("reboot system boot  5.4.0-109-generic Wed Feb  3 11:55   still running");
      }
      else if (command.equals("finger pi")) {
        client.println("Login: pi");
        client.println("Name:  ");
        client.println("Directory: /home/pi");
        client.println("Shell: /bin/bash");
      }

      // 9. Blank line, no output
      else if (command.length() == 0) { /* nothing */ }

      // 10. Unknown command
      else client.println("bash: " + command + ": command not found");
    }
    client.stop();
    Serial.println(F("Client disconnected."));   // V1 handleHoneypotClient session-end serial
  }

  WiFiServer* server_ = nullptr;
  bool   connected_ = false;
  String logBuf_[MAX_LOG];
  int    logIdx_ = 0;
  String webhook_;
};

}  // namespace evil
