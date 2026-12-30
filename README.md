<div align="center">
  
  # Evil-M5Project

  <img src="https://raw.githubusercontent.com/7h30th3r0n3/Evil-M5Project/main/SD-Card-File/img/startup.jpg" width="300" />

  ### 📡 The all-in-one WiFi · BLE · NFC · Sub-GHz · RF pentest toolkit for M5Stack &amp; ESP32

  <p>
    <a href="https://github.com/7h30th3r0n3/Evil-M5Project/stargazers"><img src="https://img.shields.io/github/stars/7h30th3r0n3/Evil-M5Project?style=for-the-badge&logo=github&color=ffd500" alt="Stars"/></a>
    <a href="https://github.com/7h30th3r0n3/Evil-M5Project/network/members"><img src="https://img.shields.io/github/forks/7h30th3r0n3/Evil-M5Project?style=for-the-badge&logo=github&color=8a2be2" alt="Forks"/></a>
    <a href="https://github.com/7h30th3r0n3/Evil-M5Project/commits/main"><img src="https://img.shields.io/github/last-commit/7h30th3r0n3/Evil-M5Project?style=for-the-badge&color=00b894" alt="Last commit"/></a>
    <img src="https://img.shields.io/badge/platform-M5Stack%20·%20ESP32-00979D?style=for-the-badge&logo=espressif&logoColor=white" alt="Platform"/>
    <img src="https://img.shields.io/badge/version-2.0.0-blue?style=for-the-badge" alt="Version"/>
    <img src="https://img.shields.io/badge/license-MIT-green?style=for-the-badge" alt="License"/>
    <a href="https://discord.com/invite/qbwAJch25S"><img src="https://img.shields.io/badge/Discord-join-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Discord"/></a>
  </p>
<p align="center">
 <a href="https://www.star-history.com/7h30th3r0n3/evil-m5project">
  <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/badge?repo=7h30th3r0n3/Evil-M5Project&type=trending&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/badge?repo=7h30th3r0n3/Evil-M5Project&type=trending" />
   <img alt="GitHub Trending Repository of the Day" src="https://api.star-history.com/badge?repo=7h30th3r0n3/Evil-M5Project&type=trending" />
  </picture>
 </a>
</p>
<b>Evil-M5Project V2.0.0</b> is a <b>multi-device</b> firmware: one codebase that runs on an <b>M5Cardputer</b> (and Core2, CoreS3, Fire, StickC Plus / Plus2, StickS3, CYD, LilyGo T-LoRa Pager and more), turning it into a pocket red-team lab with <b>110+ offensive and defensive modules</b> for WiFi, Bluetooth, NFC, Sub-GHz, LoRa and full network attacks, driven from the on-board keyboard, a remote WebUI, or the USB serial console. Built for learning network security, authorized pentests, and CTFs.

  > <i>Disclaimer</i>: The creator of Evil-M5Project is not responsible for any misuse of this tool. It is intended solely for ethical and educational purposes. Users are reminded to comply with all applicable laws and regulations in their jurisdiction. All files provided with Evil-M5Project are designed to be used in a controlled environment and must be used in compliance with all applicable laws and regulations. Misuse or illegal use of this tool is strictly prohibited and not supported by the creator.
<p>⭐ <b>A star really helps.</b> </br>

  <h3>⚡ Flash it in 30 seconds, straight from your browser</h3>
  <p>No M5Burner, no esptool, no Arduino. Open it in Chrome or Edge, plug in over USB, click Install.</p>
  <h3>👉 <a href="https://7h30th3r0n3.github.io/Evil-Flasher/">Open the Evil-Flasher</a></h3>

  <h3>🎮 No device yet? Try it in your browser</h3>
  <p>The V2 firmware running on a simulated Cardputer: same menus, same screens, same keys. Nothing is transmitted.</p>
  <h3>👉 <a href="https://7h30th3r0n3.github.io/Evil-Simulator/">Open the simulator</a> <sub>(<a href="https://github.com/7h30th3r0n3/Evil-Simulator">source</a>)</sub></h3>

  <img src="./Github-Img/Evil-Family.jpg" width="500" />

  <h3>🛒 Get the hardware &amp; support the project</h3>
  <p>
    <a href="https://shop.m5stack.com/products/m5stack-cardputer-adv-version-esp32-s3?ref=7h30th3r0n3"><b>M5Stack</b></a> ·
    <a href="https://s.click.aliexpress.com/e/_c4CfjBAR"><b>AliExpress</b></a> ·
    <a href="https://www.lilygo.cc/en-us/products/t-deck-plus-1?bg_ref=MkZ2BJ7QWY"><b>LilyGo</b></a> <code>Evil-project</code> -5% ·
    <a href="https://www.pingequa.com/EVIL5"><b>PingEqua</b></a> <code>EVIL5</code> ·
    <a href="https://ko-fi.com/7h30th3r0n3"><b>Ko-fi</b></a>
  </p>
  <p><sub>Buying through these affiliate links (or leaving a ⭐) funds the project at no extra cost to you.</sub></p>

<a id="hardware"></a>
## 🧱 Compatible hardware

### M5Stack devices
<table>
  <tr>
    <th>Device</th>
    <th>Chip</th>
    <th>Buy</th>
  </tr>
  <tr>
    <td>⭐ M5Cardputer / Cardputer ADV <sub>(recommended)</sub></td>
    <td>ESP32-S3</td>
    <td><a href="https://shop.m5stack.com/products/m5stack-cardputer-adv-version-esp32-s3?ref=7h30th3r0n3">M5Stack</a> / <a href="https://s.click.aliexpress.com/e/_c4CfjBAR">AliExpress</a></td>
  </tr>
  <tr>
    <td>M5Stack Core2</td>
    <td>ESP32</td>
    <td><a href="https://shop.m5stack.com/products/m5stack-core2-esp32-iot-development-kit-v1-1?ref=7h30th3r0n3">M5Stack</a> / <a href="https://s.click.aliexpress.com/e/_DBIMh8l">AliExpress</a></td>
  </tr>
  <tr>
    <td>M5Stack Fire</td>
    <td>ESP32</td>
    <td><a href="https://shop.m5stack.com/products/m5stack-fire-iot-development-kit-psram-v2-7?ref=7h30th3r0n3">M5Stack</a></td>
  </tr>
  <tr>
    <td>M5Stack CoreS3</td>
    <td>ESP32-S3</td>
    <td><a href="https://shop.m5stack.com/products/m5stack-cores3-esp32s3-lotdevelopment-kit?ref=7h30th3r0n3">M5Stack</a> / <a href="https://s.click.aliexpress.com/e/_DlFvqIT">AliExpress</a></td>
  </tr>
  <tr>
    <td>M5Stack CoreS3 SE</td>
    <td>ESP32-S3</td>
    <td><a href="https://shop.m5stack.com/products/m5stack-cores3-se-iot-controller-w-o-battery-bottom?ref=7h30th3r0n3">M5Stack</a></td>
  </tr>
  <tr>
    <td>M5AtomS3R <sub>(GPS cap needed)</sub></td>
    <td>ESP32-S3</td>
    <td><a href="https://shop.m5stack.com/products/atoms3r-dev-kit?ref=7h30th3r0n3">M5Stack</a></td>
  </tr>
  <tr>
    <td>M5StickC Plus v1.1</td>
    <td>ESP32</td>
    <td><a href="https://s.click.aliexpress.com/e/_olZdFPx">AliExpress</a></td>
  </tr>
  <tr>
    <td>M5StickC Plus2</td>
    <td>ESP32</td>
    <td><a href="https://s.click.aliexpress.com/e/_oBAJVn3">AliExpress</a></td>
  </tr>
  <tr>
    <td>M5StickS3</td>
    <td>ESP32-S3</td>
    <td><a href="https://shop.m5stack.com/products/m5sticks3-esp32s3-mini-iot-dev-kit?ref=7h30th3r0n3">M5Stack</a></td>
  </tr>
  <tr>
    <td>M5Stack Tab5</td>
    <td>ESP32-P4 + C6</td>
    <td><a href="https://shop.m5stack.com/products/m5stack-tab5-iot-development-kit-esp32-p4?ref=7h30th3r0n3">M5Stack</a></td>
  </tr>
  <tr>
    <td>M5PaperMono</td>
    <td>ESP32-S3</td>
    <td><a href="https://shop.m5stack.com/products/m5papermono-with-lora-nfc-800x480-3-97-eink-display?ref=7h30th3r0n3">M5Stack</a></td>
  </tr>
  <tr>
    <td>M5Stack CoreP4X</td>
    <td>ESP32-P4 + C6</td>
    <td><a href="https://shop.m5stack.com/products/m5stack-corep4x-dev-kit-with-2-64-inch-display-esp32-p4?ref=7h30th3r0n3">M5Stack</a></td>
  </tr>
</table>

### 🖥️ Other supported boards
<table>
  <tr>
    <th>Device</th>
    <th>Chip</th>
    <th>Buy</th>
  </tr>
  <tr>
    <td>CYD (ESP32-2432S028R) <sub>1× / 2× USB</sub></td>
    <td>ESP32</td>
    <td><a href="https://s.click.aliexpress.com/e/_oCIMyQN">AliExpress</a></td>
  </tr>
  <tr>
    <td>LilyGo T-Deck / T-Deck Plus <sub>(SX1262 LoRa + GNSS, trackball + keyboard)</sub></td>
    <td>ESP32-S3</td>
    <td><a href="https://www.lilygo.cc/en-us/products/t-deck-plus-1?bg_ref=MkZ2BJ7QWY">LilyGo</a> <sub>code <code>Evil-project</code> -5%</sub></td>
  </tr>
  <tr>
    <td>LilyGo T-LoRa Pager <sub>(480×222, QWERTY + rotary, SX1262 + GNSS)</sub></td>
    <td>ESP32-S3</td>
    <td><a href="https://www.lilygo.cc/en-us/products/t-lora-pager?bg_ref=MkZ2BJ7QWY">LilyGo</a> <sub>code <code>Evil-project</code> -5%</sub></td>
  </tr>
</table>

### 📟 AWOK boards
<table>
  <tr>
    <th>Device</th>
    <th>Chip</th>
    <th>Buy</th>
  </tr>
  <tr>
    <td>AWOK Dual Mini v2 <sub>(no screen)</sub></td>
    <td>2× ESP32</td>
    <td><a href="https://awokdynamics.com">AWOK</a></td>
  </tr>
  <tr>
    <td>AWOK Dual Touch v2</td>
    <td>2× ESP32</td>
    <td><a href="https://awokdynamics.com">AWOK</a> / <a href="https://lab401.com/products/awok-dual-touch-v3">Lab401</a></td>
  </tr>
  <tr>
    <td>AWOK Dual C5 Mini <sub>(no screen, 2.4 + 5 GHz)</sub></td>
    <td>2× ESP32-C5</td>
    <td><a href="https://awokdynamics.com">AWOK</a></td>
  </tr>
  <tr>
    <td>AWOK Dual C5 Touch <sub>(2.4 + 5 GHz)</sub></td>
    <td>2× ESP32-C5</td>
    <td><a href="https://lab401.com/products/awok-dual-touch-c5">Lab401</a> / <a href="https://awokdynamics.com">AWOK</a></td>
  </tr>
</table>
</div>

<a id="extras"></a>
<div align="center">

## 📦 Add-on caps & accessories

<table>
  <tr>
    <th>Add-on</th>
    <th>Unlocks</th>
    <th>Buy</th>
  </tr>
  <tr>
    <td><strong>SD Card</strong> <sub>(FAT32)</sub></td>
    <td>Captures, portals, maps, WiGLE (strongly recommended)</td>
    <td>any</td>
  </tr>
  <tr>
    <td><strong>Cap CC1101-NFC</strong> <sub>(Cardputer)</sub></td>
    <td>Sub-GHz + NFC toolkits</td>
    <td><a href="https://shop.m5stack.com/products/cap-cc1101-nfc-for-cardputer?ref=7h30th3r0n3">M5Stack</a></td>
  </tr>
  <tr>
    <td><strong>Cap LoRa-1262</strong> <sub>(Cardputer ADV)</sub></td>
    <td>LoRaWAN sniffer, PoisonMesh / PoisonCore, GPS wardriving</td>
    <td><a href="https://shop.m5stack.com/products/cap-lora-1262-for-cardputer-adv-sx1262-atgm336h?ref=7h30th3r0n3">M5Stack</a></td>
  </tr>
  <tr>
    <td><strong>PingEqua Scout Cap</strong> <sub>(Cardputer ADV)</sub></td>
    <td>ESP32-C5 + GNSS → 2.4 + 5 GHz wardriving &amp; on-board GPS</td>
    <td><a href="https://collabs.shop/ofcl4f">PingEqua</a></td>
  </tr>
  <tr>
    <td><strong>PingEqua Hydra RF</strong> <sub>(Cardputer ADV)</sub></td>
    <td>CC1101 + nRF24 (Sub-GHz + nRF24 toolkits)</td>
    <td><a href="https://collabs.shop/yu8kfp">433 MHz</a> / <a href="https://collabs.shop/7fxkdd">868 MHz</a> / <a href="https://www.pingequa.com/products/cardputer-adv-hydra-rf-924?dt_id=3857457&amp;utm_source=affiliate&amp;ref=7h30th3r0n3">915 MHz</a></td>
  </tr>
  <tr>
    <td><strong>PingEqua RF Pack</strong> <sub>(StickS3)</sub></td>
    <td>CC1101 + nRF24 + built-in MicroSD slot</td>
    <td><a href="https://www.pingequa.com/products/m5stack-sticks3-rf-pack-424?dt_id=3857457&amp;utm_source=affiliate&amp;ref=7h30th3r0n3">433 MHz (RF Pack 424)</a> / <a href="https://www.pingequa.com/products/s3-rf924?dt_id=3857457&amp;utm_source=affiliate&amp;ref=7h30th3r0n3">915 MHz (RF Pack 924)</a></td>
  </tr>
  <tr>
    <td><strong>PingEqua Stick RF 424</strong> <sub>(StickC Plus / Plus2)</sub></td>
    <td>CC1101 433 MHz + nRF24 (Sub-GHz + nRF24 toolkits)</td>
    <td><a href="https://collabs.shop/4sfrow">433 MHz (Stick RF 424)</a></td>
  </tr>
  <tr>
    <td><strong>M5 GPS Module</strong></td>
    <td>GPS for boards without on-board GNSS</td>
    <td><a href="https://shop.m5stack.com/products/gps-bds-unit-with-sma-antenna-at6668?ref=7h30th3r0n3">M5Stack</a> / <a href="https://s.click.aliexpress.com/e/_oB7Yknf">DIY</a></td>
  </tr>
  <tr>
    <td><strong>M5 LLM Module</strong></td>
    <td>On-device LLM chat</td>
    <td><a href="https://shop.m5stack.com/products/m5stack-llm-large-language-model-module-kit-ax630c?ref=7h30th3r0n3">M5Stack</a> / <a href="https://s.click.aliexpress.com/e/_omg0Ezb">AliExpress</a></td>
  </tr>
</table>

---
<a id="whats-inside"></a>
<div align="center">
  
## 🧰 What's inside

</div>

<p align="center">
  <img src="Github-Img/cat-wifi.png" width="760" alt="WiFi modules" /><br/><br/>
  <img src="Github-Img/cat-network.png" width="760" alt="Network modules" /><br/><br/>
  <img src="Github-Img/cat-bluetooth.png" width="760" alt="Bluetooth modules" /><br/><br/>
  <img src="Github-Img/cat-nfc.png" width="760" alt="NFC / RFID modules" /><br/><br/>
  <img src="Github-Img/cat-subghz.png" width="760" alt="Sub-GHz & RF modules" /><br/><br/>
  <img src="Github-Img/cat-tooling.png" width="760" alt="Tooling & system modules" />
</p>

---
<div align="center">
  
## 📖 Wiki

Full guides, per-module docs and tutorials live in the **[project wiki](https://github.com/7h30th3r0n3/Evil-M5Project/wiki)**.

<a href="https://github.com/7h30th3r0n3/Evil-M5Project/wiki">
  <img src="./Github-Img/wiki.png" width="300" alt="Evil-M5Project wiki" />
</a>

---

<a id="rig-slave"></a>
## ESP32 Rig Slave (advanced, optional)

> You do **not** need this to use Evil on a single device. It is an optional multi-board wardriving setup.

Flash any spare ESP32 as a **wardriving slave**: it sniffs SSIDs (and EAPOL) on assigned channels and streams them to the **Cardputer** running in wardriving master mode. Add one slave per channel to cover all 14 of the 2.4 GHz channels at once without hopping, and the Cardputer links each SSID to GPS coordinates in a WiGLE-compatible CSV. Boards with an external antenna reach further.

**Tested slaves:** [AtomS3](https://s.click.aliexpress.com/e/_DnDXSKJ), [AtomS3 Lite](https://s.click.aliexpress.com/e/_Dm0e95D), [ESP32-C3](https://s.click.aliexpress.com/e/_DD1yibp) (pick a set with an antenna), [WEMOS D1 Mini](https://s.click.aliexpress.com/e/_DEWPrnz), [ESP32-C5](https://fr.aliexpress.com/item/1005009128201189.html). Needs Evil v2.0.0 on the master. Full build and wiring guide: [wiki](https://github.com/7h30th3r0n3/Evil-M5Project/wiki).

**Ready-to-use ESP32-C5 options:** [PingEqua Scout Lite](https://www.pingequa.com/products/scout-lite?dt_id=3857457&utm_source=affiliate&ref=7h30th3r0n3) (standalone USB-C ESP32-C5 + L86 GPS + external SMA antenna) and [PingEqua Scout Cap](https://collabs.shop/ofcl4f) (Cardputer ADV plug-in C5 + GNSS, also usable over USB-C).

Below: a rig of 8 ESP32-C3 wired in parallel, 6 scanning channels 1, 3, 6, 9, 11, 13 statically and 2 hopping across 2, 4, 5, 7 and 8, 10, 12, 14.
<div align="center">
<img src="./Github-Img/slavemonster1.jpg" width="48%" alt="8-ESP32 wardriving rig, front" /> <img src="./Github-Img/slavemonster2.jpg" width="48%" alt="8-ESP32 wardriving rig, wiring" />
</div>

**Community rigs** (full photos and 3D-print STLs in each folder):
<div align="center">
<img src="./Github-Img/esp32rig/PierreAdams/IMG_9915.jpg" width="31%" alt="PierreAdams ESP32 rig" /> <img src="./Github-Img/esp32rig/Nefast/nefast-rig-1.jpg" width="31%" alt="Nefast ESP32 rig" /> <img src="./Github-Img/esp32rig/Hosseios/hosseios-1.jpg" width="31%" alt="Hosseios ESP32 rig" />
</div>
<sub>Full build tutorials in the wiki: <a href="https://github.com/7h30th3r0n3/Evil-M5Project/wiki/ESP32-RIG-tutorial#pierreadams">PierreAdams</a>, <a href="https://github.com/7h30th3r0n3/Evil-M5Project/wiki/ESP32-RIG-tutorial#nefast">Nefast</a> and <a href="https://github.com/7h30th3r0n3/Evil-M5Project/wiki/ESP32-RIG-tutorial#hosseios">Hosseios</a>. Share yours on the <a href="https://discord.com/invite/qbwAJch25S">Discord</a>.</sub>
</div>
</div>

<a id="acknowledgements"></a>
## Acknowledgements

- [@SpacehuhnTech](https://github.com/SpacehuhnTech) for the deauther bypass and for the fantastic work that is really inspiring.
- [@evilsocket](https://github.com/evilsocket) for the concept of pwnagotchi and pwngrid.
- [@G4lile0](https://github.com/G4lile0) for the wifi-hash-monster.
- [@K3YOMI](https://github.com/K3YOMI) for the Wall Of Flipper.
- [@pr3y](https://github.com/pr3y) for help and Bruce code.
- [@bmorcelli](https://github.com/bmorcelli) for the help and Bruce code too.
- [@justcallmekoko](https://github.com/justcallmekoko) for the Marauder.
- [@Talking Sasquach](https://www.youtube.com/@TalkingSasquach) for creating video content about the project.
- [@Sam X Plogs](https://www.youtube.com/@samxplogs) for creating video content about the project.
- [@dagnazty](https://github.com/dagnazty) for the fantastic work on M5dial. 
- [@LaikaSpaceDawg](https://github.com/LaikaSpaceDawg) for the work on the code.
- [@geo-tp](https://github.com/geo-tp/) for the work on the sd-card to usb.
- [@Furrtek](https://www.furrtek.org/?a=esl) for the incredible work of reverse engineering of ESL tag. (You should definitely check the blog if you like hardware).
- [@i12bp8](https://github.com/i12bp8) for porting ESL TagTinker to the Flipper.
- [@TenoTrash](https://github.com/TenoTrash) for PoisonMesh and PoisonCore, the LoRa / Meshtastic / MeshCore pentest launchers ([PR #136](https://github.com/7h30th3r0n3/Evil-M5Project/pull/136), original project: [TenoTrash/PoisonMesh](https://github.com/TenoTrash/PoisonMesh)).
- [@PierreAdams](https://github.com/PierreAdams/) for the documentation on the rig build. 
- [@RocketGod](https://github.com/RocketGod-git) for ProtoPirate, the sub-GHz car key decoders ported into the Sub-GHz toolkit (used with the author's permission, see [LICENSES.md](./LICENSES.md)).
- [@pr3y](https://github.com/pr3y) and the Bruce project for the sub-GHz gate decoders (Bruce PR #2675), see [LICENSES.md](./LICENSES.md).

And to all the beta testers on the Discord:

- [@KamiLocura]<br/>
- [@Skedone]<br/>
- [@toxiccpappii]<br/>
- [@OarisKiller]<br/>
- [@hosseios]<br/>
- [@BrownNoise]<br/>
- [@DAKKA]<br/>
- [@KNAX]<br/>
- [@jader242]<br/>
- [@anubisdarkwatch]<br/>

---

<a id="license"></a>
## License

Evil-M5Project is released under the MIT License. Two Sub-GHz source files come from other projects under copyleft licenses; see **[LICENSES.md](./LICENSES.md)** for their provenance and the permission status of each.

MIT License

Copyright (c) 2023-2027 7h30th3r0n3

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

