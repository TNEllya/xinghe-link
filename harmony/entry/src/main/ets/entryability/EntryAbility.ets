import UIAbility from '@ohos.app.ability.UIAbility';
import window from '@ohos.window';
import common from '@ohos.app.ability.common';
import wantAgent from '@ohos.app.ability.wantAgent';
import backgroundTaskManager from '@ohos.resourceschedule.backgroundTaskManager';

import { XhlDiscovery, XhlIdentity, XhlServer, XhlStore } from '../xhl/XhlNode';

/** 进程内单例：页面与 Ability 共用 */
export class XhlApp {
  static identity: XhlIdentity | null = null;
  static store: XhlStore | null = null;
  static server: XhlServer | null = null;
  static discovery: XhlDiscovery | null = null;
  static logs: string[] = [];
  static received: string[] = [];
  static peers: string[] = [];

  static log(s: string): void {
    const t: string = new Date().toTimeString().substring(0, 8);
    XhlApp.logs.unshift(t + ' ' + s);
    if (XhlApp.logs.length > 200) {
      XhlApp.logs.pop();
    }
  }

  /** 幂等启动：起 TCP 服务 + UDP 发现 + 后台数据传输任务 */
  static async boot(ctx: common.UIAbilityContext): Promise<void> {
    if (XhlApp.server !== null) {
      return;
    }
    const dir: string = ctx.filesDir;
    XhlApp.identity = await XhlIdentity.load(dir, 'HarmonyOS 设备');
    XhlApp.store = new XhlStore(dir);

    const srv: XhlServer = new XhlServer(XhlApp.identity, XhlApp.store);
    srv.onLog = (s: string): void => XhlApp.log(s);
    srv.onReceived = (p: string): void => {
      XhlApp.received.unshift(p);
      XhlApp.log('已接收 ' + p);
    };
    await srv.start();
    XhlApp.server = srv;

    const disc: XhlDiscovery = new XhlDiscovery(XhlApp.identity);
    disc.onLog = (s: string): void => XhlApp.log(s);
    disc.onPeer = (name: string, ip: string, port: number): void => {
      const line: string = name + ' @ ' + ip + ':' + port;
      if (XhlApp.peers.indexOf(line) < 0) {
        XhlApp.peers.push(line);
        XhlApp.log('发现 ' + line);
      }
    };
    // 鸿蒙侧没有"开热点"的公开 API：这里只负责在已有 Wi-Fi/热点内被发现
    await disc.start(ctx);
    XhlApp.discovery = disc;

    // 长时间传输：申请 DATA_TRANSFER 持续任务，否则息屏会被冻结
    try {
      const info: wantAgent.WantAgentInfo = {
        wants: [{ bundleName: ctx.abilityInfo.bundleName, abilityName: 'EntryAbility' }],
        actionType: wantAgent.OperationType.START_ABILITY,
        requestCode: 0,
        actionFlags: [wantAgent.WantAgentFlags.UPDATE_PRESENT_FLAG],
      };
      const agent: wantAgent.WantAgent = await wantAgent.getWantAgent(info);
      await backgroundTaskManager.startBackgroundRunning(ctx,
        backgroundTaskManager.BackgroundMode.DATA_TRANSFER, agent);
      XhlApp.log('已申请后台数据传输');
    } catch (e) {
      XhlApp.log('后台任务申请失败（可忽略）：' + (e as Error).message);
    }
  }
}

export default class EntryAbility extends UIAbility {
  onCreate(): void {
    XhlApp.log('EntryAbility 创建');
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    windowStage.loadContent('pages/Index', (err) => {
      if (err.code) {
        return;
      }
      XhlApp.boot(this.context).catch((e: Error): void => XhlApp.log('启动失败 ' + e.message));
    });
  }

  onDestroy(): void {
    XhlApp.log('EntryAbility 销毁');
  }
}
