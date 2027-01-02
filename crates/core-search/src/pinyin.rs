//! Zero-dependency lightweight Chinese Pinyin initial mapping for hot-path search.

use std::sync::OnceLock;

/// Compact grouped table of high-frequency Simplified Chinese characters mapped
/// to their lowercase ASCII Pinyin initial (`a`..=`z`, excluding `i`/`u`/`v`).
///
/// Covers macOS system apps, preference panes, system commands, Universal Actions,
/// popular Chinese apps, and daily file/document vocabulary with zero external
/// dependencies and O(log N) lookup after one-time initialization.
const PINYIN_GROUPS: [(u8, &str); 23] = [
    (b'a', "阿啊矮爱安暗按案昂奥澳傲"),
    (
        b'b',
        "八巴吧把爸霸白百摆败班般搬板版办半伴扮帮邦榜绑包褒保宝报抱爆杯碑北备背倍被奔本笨崩逼鼻比笔彼币必闭毕避壁臂边编扁便变遍辨标表别宾冰兵柄并病拨波播玻博伯驳薄补捕布步部簿哔",
    ),
    (
        b'c',
        "擦猜才材财采彩菜参餐残惨仓苍藏操曹草册侧测策层插查察茶差拆柴产阐颤昌长肠尝常偿厂场畅唱抄超朝潮吵炒车扯彻撤尘臣沉陈晨衬称成呈承诚城程惩乘吃池驰迟持尺齿匙赤充冲虫崇抽仇绸筹酬丑臭出初除厨础储处触穿传船串喘串窗床闯创吹垂锤春纯唇词辞磁慈此次刺匆葱从丛凑粗促醋簇催脆翠存寸村错措",
    ),
    (
        b'd',
        "达答打大呆代带待袋戴丹单担胆淡弹蛋当挡党荡刀导岛倒到盗道稻得德的灯登等低滴迪敌笛底抵地弟帝递第颠典点电店垫淀殿雕吊调掉跌叠丁叮盯钉顶定订丢东冬懂动冻洞都斗抖豆逗督毒独读堵赌杜肚度渡端短段断锻堆队对兑顿盾钝多夺朵躲",
    ),
    (b'e', "额俄鹅蛾恶饿恩而儿耳尔二"),
    (
        b'f',
        "发乏伐罚阀法番翻凡烦繁反返犯泛饭范贩方芳防妨房仿访纺放飞非啡肥匪肺废费分芬纷粉份奋愤粪丰风枫封疯峰锋蜂逢缝凤奉佛否夫肤扶服浮符福幅府辅腐父付负妇附复赴副傅富覆",
    ),
    (
        b'g',
        "该改盖概干甘杆肝赶敢感刚岗纲钢缸港高搞告哥歌割格革隔葛个各给根跟更耕工弓公功攻供宫恭贡共勾沟狗构购够估姑孤古谷股骨鼓固故顾瓜刮挂拐怪关观官冠馆管贯惯灌光广逛归龟规轨鬼柜贵桂滚棍锅国果裹过",
    ),
    (
        b'h',
        "哈孩海害含寒韩罕喊汉汗旱航豪毫好号耗喝合何和河核荷盒贺黑痕很狠恨恒横衡轰红宏洪鸿虹候后厚呼乎忽狐胡壶湖糊虎互户护花华滑化划画话怀坏欢还环缓换唤患荒慌皇黄晃灰挥恢辉回毁汇会绘惠慧婚浑魂混活火伙或货获祸霍",
    ),
    (
        b'j',
        "机肌鸡积基绩激及吉级即极急疾集籍几己挤脊计记纪技际剂季既济继寄加夹佳家嘉甲假价驾架嫁尖坚间肩艰兼监检简碱剪减见件建健剑渐践鉴键箭江姜将奖讲降交郊娇浇骄胶焦觉角脚较教阶皆接揭街节劫杰洁结捷截竭姐解介界借戒届巾今斤金津筋紧锦仅尽进近晋禁京经惊精睛井颈景警净径竞境敬静镜纠究久九酒旧救就居拘狙局菊橘举矩句巨拒具俱剧据距聚卷倦决绝掘军君均菌俊峻",
    ),
    (
        b'k',
        "卡开凯刊勘堪砍看康慷抗考烤靠科颗壳咳可渴克刻客课肯恳坑空孔恐控口扣枯哭苦库裤夸垮跨块快宽款筐狂况矿框亏盔窥葵魁愧溃昆困扩括阔",
    ),
    (
        b'l',
        "拉啦喇腊辣来赖兰拦栏蓝篮览懒烂滥郎狼廊朗浪捞劳牢老乐勒雷累冷梨离黎礼李里理力历立丽利励例粒联连怜帘莲廉脸练炼恋链良凉梁粮两亮谅辆量聊疗辽僚了料列劣烈猎裂邻林临淋磷灵铃陵零龄领令另溜刘流浏留柳六龙笼隆垄楼漏露篓卢炉芦鲁陆录鹿路律虑率绿滤略轮伦论罗萝逻螺裸落络骆",
    ),
    (
        b'm',
        "妈麻马码玛吗买迈麦卖脉满慢漫忙盲茫猫毛矛茅茂冒贸帽貌么没枚眉梅媒煤每美妹门闷们萌盟猛蒙梦迷谜米秘密蜜眠棉免勉面苗描秒妙庙灭民敏名明鸣命摸模膜磨魔抹末沫莫墨默谋某母木目牧幕墓慕暮",
    ),
    (
        b'n',
        "拿哪那纳钠乃奶耐男南难囊挠脑闹呢内嫩能妮尼泥拟你逆年念娘酿鸟尿捏您宁凝牛扭纽农浓弄奴努怒女暖挪诺",
    ),
    (b'o', "欧偶呕"),
    (
        b'p',
        "趴爬怕拍排牌派攀盘判叛盼旁庞胖抛跑泡陪培赔佩配喷盆朋棚膨捧碰批披劈皮疲脾匹屁偏篇片骗漂飘票拼贫频品聘乒平评凭苹屏瓶坡泼颇婆迫破剖扑铺普谱瀑",
    ),
    (
        b'q',
        "七妻凄栖期欺漆齐其奇祈企启起气弃汽契器恰洽千迁牵铅谦签前钱潜浅欠歉枪腔强墙抢悄敲乔桥瞧巧切茄且窃亲侵琴禽勤青轻倾清情晴庆穷丘秋求球区曲驱屈趋取娶去趣圈全权泉拳犬劝券缺却确鹊群裙",
    ),
    (
        b'r',
        "然燃染嚷让饶扰绕惹热人仁忍认任仍日荣容融溶柔肉如儒乳辱入软锐瑞润若弱",
    ),
    (
        b's',
        "撒洒萨塞赛三伞散桑嗓丧扫嫂色森僧杀沙纱傻啥筛晒山删衫闪陕善扇散伤商赏上尚烧稍梢少哨舌蛇舍设社射涉摄申伸身深神审婶肾甚渗慎升生声牲胜省圣盛剩尸失师诗施狮湿十石时识实拾食蚀史使始驶士氏世市示式事侍势视试饰室逝释收手守首寿受兽售授瘦书殊叔舒疏输蔬熟暑署属鼠术束述树竖数刷耍衰摔甩帅双霜爽谁水税睡顺瞬说硕丝司私思斯撕死四寺似饲松耸宋送诵搜艘苏俗素速宿塑酸算虽随岁碎穗孙损笋缩所索锁",
    ),
    (
        b't',
        "他她它塌塔踏胎台抬太态泰贪摊滩坛谈弹坦毯叹炭探汤唐堂塘躺烫涛掏逃桃陶讨套特疼腾梯踢提题体替天添田甜填挑条跳贴铁厅听亭庭停挺通同铜童统桶痛偷头投透突图徒涂屠土吐兔团推腿退吞屯托拖脱妥拓",
    ),
    (
        b'w',
        "挖娃瓦外弯湾玩顽完晚碗万汪亡王网往忘旺望危威微为违围唯维伟伪尾纬委卫未位味畏胃喂慰温文纹闻稳问翁窝我卧握乌污屋无吴五午伍武舞务物误悟雾坞",
    ),
    (
        b'x',
        "西吸希昔析息悉惜稀溪膝习席袭洗喜戏系细瞎虾峡狭霞下夏吓仙先纤掀鲜闲弦贤咸衔嫌显险县现限线宪陷献乡相香箱详祥享响想向项象像橡削消宵销小晓孝效校笑些歇协邪胁斜谐携鞋写泄泻卸屑械谢心辛欣新薪信兴星腥刑行形型醒姓幸性凶兄胸雄熊休修羞朽秀袖绣虚需须徐许序叙绪续宣悬旋选学雪血寻巡询循训讯迅逊",
    ),
    (
        b'y',
        "压呀鸦鸭牙芽崖哑雅亚咽烟淹延严言岩沿炎研盐颜眼演厌宴艳验焰雁燕央扬羊阳杨洋仰养氧样腰邀摇遥咬药要耀爷也冶野业叶页夜液一衣依医仪宜姨移遗疑乙已以蚁椅义亿忆艺议亦异译易疫益谊意毅翼因阴音姻银引饮隐印应英婴鹰迎盈营蝇赢影映硬拥庸永泳咏勇涌用优忧幽悠尤由邮犹油游友有又右幼诱于予余鱼娱渔与宇羽雨语玉育郁浴预域欲遇喻御裕愈誉冤元员园原圆援缘源远院愿约月悦阅越跃云匀允运晕韵孕",
    ),
    (
        b'z',
        "杂砸灾栽宰载再在咱暂赞脏葬遭糟早枣澡燥躁责择则泽贼怎增曾赠扎渣眨炸摘宅窄债沾粘展占战站张章涨掌丈仗帐账胀障招昭找召兆照罩遮折哲者这浙珍真针侦诊镇阵振震争征挣睁蒸整正证政郑症之支汁芝知织肢脂值职植殖止只旨址纸指至志制质治致智置中忠终钟肿种仲众重州舟周洲粥轴肘皱昼朱株珠诸猪竹逐烛煮嘱主柱助注驻柱著筑抓爪专砖转赚庄装壮状撞追准捉桌着啄滋资姿紫子字自宗综总纵走奏租足族阻组祖钻嘴最罪醉尊遵昨左作坐座做",
    ),
];

fn lookup_table() -> &'static [(char, u8)] {
    static TABLE: OnceLock<Vec<(char, u8)>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut pairs = Vec::with_capacity(2_048);
        for &(initial, chars) in &PINYIN_GROUPS {
            for ch in chars.chars() {
                pairs.push((ch, initial));
            }
        }
        pairs.sort_unstable_by_key(|&(ch, _)| ch);
        pairs.dedup_by_key(|(ch, _)| *ch);
        pairs
    })
}

/// Returns the lowercase ASCII Pinyin initial (`'a'..='z'`) for a common
/// Simplified Chinese character, or `None` if unmapped.
#[inline]
pub fn pinyin_initial(ch: char) -> Option<char> {
    if !is_cjk_ideograph(ch) {
        return None;
    }
    let table = lookup_table();
    table
        .binary_search_by_key(&ch, |&(entry, _)| entry)
        .ok()
        .map(|idx| table[idx].1 as char)
}

/// Extracts lowercase ASCII Pinyin initials from CJK characters in `text` into `out`,
/// bounded to `max_bytes`.
pub fn extract_pinyin_initials_into(text: &str, max_bytes: usize, out: &mut String) {
    out.clear();
    if text.is_ascii() {
        return;
    }
    for ch in text.chars() {
        if out.len() >= max_bytes {
            break;
        }
        if let Some(initial) = pinyin_initial(ch) {
            out.push(initial);
        }
    }
}

/// Returns the concatenated lowercase Pinyin initials of all mapped CJK characters
/// in `text` (e.g. `"活动监视器"` -> `"hdjsq"`, `"访达"` -> `"fd"`).
pub fn pinyin_initials(text: &str) -> String {
    let mut out = String::new();
    extract_pinyin_initials_into(text, 64, &mut out);
    out
}

#[inline]
fn is_cjk_ideograph(ch: char) -> bool {
    matches!(ch as u32, 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_common_macos_and_chinese_app_initials() {
        assert_eq!(pinyin_initials("访达"), "fd");
        assert_eq!(pinyin_initials("终端"), "zd");
        assert_eq!(pinyin_initials("系统设置"), "xtsz");
        assert_eq!(pinyin_initials("计算器"), "jsq");
        assert_eq!(pinyin_initials("备忘录"), "bwl");
        assert_eq!(pinyin_initials("日历"), "rl");
        assert_eq!(pinyin_initials("活动监视器"), "hdjsq");
        assert_eq!(pinyin_initials("预览"), "yl");
        assert_eq!(pinyin_initials("微信"), "wx");
        assert_eq!(pinyin_initials("清空废纸篓"), "qkfzl");
        assert_eq!(pinyin_initials("屏幕保护"), "pmbh");
        assert_eq!(pinyin_initials("推出所有磁盘"), "tcsycp");
        assert_eq!(pinyin_initials("隐藏其他应用"), "ycqtyy");
        assert_eq!(pinyin_initials("Finder · 访达"), "fd");
    }

    #[test]
    fn ascii_text_yields_empty_pinyin_initials() {
        assert_eq!(pinyin_initials("Visual Studio Code"), "");
    }
}
