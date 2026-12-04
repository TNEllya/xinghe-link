import connection from '@ohos.net.connection';
import common from '@ohos.app.ability.common';
import { XhlApp } from '../entryability/EntryAbility';

@Entry
@Component
struct Index {
  @State logs: string[] = [];
  @State peers: string[] = [];
  @State received: string[] = [];
  @State localIp: string = '获取中…';
  @State running: boolean = false;
  private timer: number = -1;

  aboutToAppear(): void {
    // 静态状态不会自动驱动 UI，用 1s 轮询刷新（个人互传场景足够，且比状态总线简单）
    this.timer = setInterval((): void => {
      this.logs = XhlApp.logs.slice(0, 40);
      this.peers = XhlApp.peers.slice(0, 10);
      this.received = XhlApp.received.slice(0, 10);
      this.running = XhlApp.server !== null;
    }, 1000);
    this.refreshIp();
  }

  aboutToDisappear(): void {
    if (this.timer >= 0) {
      clearInterval(this.timer);
    }
  }

  private refreshIp(): void {
    try {
      const props = connection.getConnectionProperties(connection.getDefaultNetSync());
      for (let i: number = 0; i < props.linkAddresses.length; i++) {
        const a = props.linkAddresses[i].address;
        if (a.family === 1 && a.address !== '127.0.0.1') {
          this.localIp = a.address;
          return;
        }
      }
      this.localIp = '未连接 Wi-Fi';
    } catch (e) {
      this.localIp = '未连接 Wi-Fi';
    }
  }

  build() {
    Column({ space: 12 }) {
      Text('星河互联 · HarmonyOS 端')
        .fontSize(20).fontWeight(FontWeight.Bold).margin({ top: 18 })

      Row({ space: 8 }) {
        Text(this.running ? '● 服务运行中' : '○ 未启动')
          .fontSize(13)
          .fontColor(this.running ? '#2e7d32' : '#c62828')
        Blank()
        Button('刷新')
          .fontSize(13)
          .height(30)
          .onClick((): void => {
            this.refreshIp();
            if (XhlApp.discovery !== null) {
              XhlApp.discovery.probe();
            }
          })
      }
      .width('92%')

      Column({ space: 4 }) {
        Text('本机地址').fontSize(12).fontColor('#888')
        Text(this.localIp + ':47821')
          .fontSize(22).fontWeight(FontWeight.Medium)
        Text('iPhone 端「手动输入对端地址」填这个；\n或用同一热点，让 iOS 端广播发现。')
          .fontSize(12).fontColor('#666').textAlign(TextAlign.Center)
      }
      .padding(14)
      .width('92%')
      .backgroundColor('#f3f4f6')
      .borderRadius(12)

      Column({ space: 6 }) {
        Text('附近设备').fontSize(13).fontColor('#888').width('92%')
        if (this.peers.length === 0) {
          Text('暂无（iPhone 端需点“刷新”触发广播）')
            .fontSize(12).fontColor('#999').width('92%')
        }
        ForEach(this.peers, (p: string): void => {
          Text(p).fontSize(14).width('92%')
        }, (p: string): string => p)
      }
      .width('92%')

      Column({ space: 6 }) {
        Text('已接收').fontSize(13).fontColor('#888').width('92%')
        if (this.received.length === 0) {
          Text('暂无').fontSize(12).fontColor('#999').width('92%')
        }
        ForEach(this.received, (p: string): void => {
          Text(p.substring(p.lastIndexOf('/') + 1)).fontSize(13).width('92%')
        }, (p: string): string => p)
      }
      .width('92%')

      Column({ space: 2 }) {
        Text('日志').fontSize(13).fontColor('#888').width('92%')
        List({ space: 2 }) {
          ForEach(this.logs, (l: string): void => {
            ListItem() {
              Text(l).fontSize(11).fontColor('#444').width('100%')
            }
          }, (l: string): string => l)
        }
        .height(200)
        .width('92%')
      }

      Blank()
    }
    .width('100%')
    .height('100%')
    .backgroundColor('#ffffff')
  }
}
