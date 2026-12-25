/**
 * Localized message catalogs for `@stentor/ui` Phase 11 screens & shell navigation.
 * Includes English (`en`, LTR) and Arabic (`ar`, RTL verification locale).
 */

export type StentorLocale = "en" | "ar";

export interface StentorMessages {
  nav: {
    primaryLabel: string;
    mobileLabel: string;
    chats: string;
    calls: string;
    broadcast: string;
    communities: string;
    settings: string;
    profileAccount: string;
    cycleTheme: string;
    back: string;
  };
  channels: {
    title: string;
    newChannel: string;
    searchPlaceholder: string;
    subscribersCount: string;
    latest: string;
    viewsCount: string;
    following: string;
    follow: string;
    muteNotifications: string;
    unmuteNotifications: string;
    copyLink: string;
    linkCopied: string;
    publishPost: string;
    publishTitlePlaceholder: string;
    publishBodyPlaceholder: string;
    emptyTitle: string;
    emptyDesc: string;
    createModalTitle: string;
    createModalSubtitle: string;
    channelNameLabel: string;
    channelHandleLabel: string;
    channelDescLabel: string;
    createSubmit: string;
    cancel: string;
    backToChannels: string;
    adminOnlyNote: string;
    invalidHandleError: string;
  };
  communities: {
    searchPlaceholder: string;
    membersCount: string;
    addRoom: string;
    inviteLink: string;
    inviteCopied: string;
    announcements: string;
    announcementsSub: string;
    newBadge: string;
    rooms: string;
    membersAndRoles: string;
    activeCount: string;
    encryptedLabel: string;
    roleOwner: string;
    roleAdmin: string;
    roleModerator: string;
    roleMember: string;
    manageRoles: string;
    addRoomModalTitle: string;
    roomNameLabel: string;
    roomDescLabel: string;
    roomEncryptedLabel: string;
    createRoomSubmit: string;
    cancel: string;
    backToCommunities: string;
    emptyRoomsTitle: string;
    emptyRoomsDesc: string;
    bottomSearch: string;
    bottomNewRoom: string;
    bottomNotifications: string;
    bottomPreferences: string;
    bottomShare: string;
  };
  callLinks: {
    breadcrumb: string;
    title: string;
    e2eeBadge: string;
    newCall: string;
    createBannerTitle: string;
    createBannerSub: string;
    callHistory: string;
    createCardTitle: string;
    createCardSub: string;
    callType: string;
    video: string;
    audio: string;
    permissions: string;
    allowGuests: string;
    requireApproval: string;
    linkExpiry: string;
    expiry24h: string;
    expiry7d: string;
    expiryNever: string;
    maxParticipants: string;
    generateLink: string;
    copy: string;
    copied: string;
    revoke: string;
    revoked: string;
    showQr: string;
    qrModalTitle: string;
    qrModalSub: string;
    activeLinksTitle: string;
    activeLinksSub: string;
    noActiveLinks: string;
    guestEnabled: string;
    approvalRequired: string;
    expiresIn: string;
    neverExpires: string;
    joinAsGuestTitle: string;
    joinAsGuestSub: string;
    displayNamePlaceholder: string;
    joinCall: string;
    sframeBadge: string;
    guestJoinedMsg: string;
    guestPendingMsg: string;
    defaultLinkLabel: string;
    callTabsAria: string;
    tabLinks: string;
    tabRooms: string;
    close: string;
    missed: string;
    incoming: string;
    outgoing: string;
  };
}

export const MESSAGES_EN: StentorMessages = {
  nav: {
    primaryLabel: "Primary navigation",
    mobileLabel: "Mobile navigation",
    chats: "Chats",
    calls: "Calls",
    broadcast: "Broadcast",
    communities: "Communities",
    settings: "Settings",
    profileAccount: "Profile and account",
    cycleTheme: "Cycle theme",
    back: "Back",
  },
  channels: {
    title: "Broadcast",
    newChannel: "New Channel",
    searchPlaceholder: "Search channels…",
    subscribersCount: "{count} subscribers",
    latest: "Latest",
    viewsCount: "{count} views",
    following: "Following",
    follow: "Follow",
    muteNotifications: "Mute notifications",
    unmuteNotifications: "Unmute notifications",
    copyLink: "Copy channel link",
    linkCopied: "Channel link copied",
    publishPost: "Publish",
    publishTitlePlaceholder: "Headline…",
    publishBodyPlaceholder: "Write an encrypted update for subscribers…",
    emptyTitle: "No broadcast channels",
    emptyDesc: "Create an admin-only channel to publish announcements.",
    createModalTitle: "New broadcast channel",
    createModalSubtitle: "Only owners and admins can publish updates to subscribers.",
    channelNameLabel: "Channel name",
    channelHandleLabel: "Handle slug",
    channelDescLabel: "Description",
    createSubmit: "Create Channel",
    cancel: "Cancel",
    backToChannels: "Back to channels",
    adminOnlyNote: "Only admins can post",
    invalidHandleError: "Use 3–32 lowercase letters, numbers, hyphens, or underscores.",
  },
  communities: {
    searchPlaceholder: "Search communities…",
    membersCount: "{count} members",
    addRoom: "Add Room",
    inviteLink: "Invite Link",
    inviteCopied: "Community invite link copied",
    announcements: "Announcements",
    announcementsSub: "Read-only official release notes and security advisories",
    newBadge: "{count} new",
    rooms: "Rooms",
    membersAndRoles: "Members & Roles ({count})",
    activeCount: "{count} active",
    encryptedLabel: "End-to-end encrypted",
    roleOwner: "Owner",
    roleAdmin: "Admin",
    roleModerator: "Moderator",
    roleMember: "Member",
    manageRoles: "Manage member roles",
    addRoomModalTitle: "Add room to community",
    roomNameLabel: "Room slug",
    roomDescLabel: "Topic summary",
    roomEncryptedLabel: "End-to-end encrypted (MLS)",
    createRoomSubmit: "Create Room",
    cancel: "Cancel",
    backToCommunities: "Back to communities",
    emptyRoomsTitle: "No rooms yet",
    emptyRoomsDesc: "Add an encrypted room to organize discussions.",
    bottomSearch: "Search community",
    bottomNewRoom: "New room",
    bottomNotifications: "Notification settings",
    bottomPreferences: "Community preferences",
    bottomShare: "Share invite link",
  },
  callLinks: {
    breadcrumb: "Calls Hub / Shareable Call Links",
    title: "Calls Hub",
    e2eeBadge: "End-to-End Encrypted",
    newCall: "New Call",
    createBannerTitle: "Create Call Link",
    createBannerSub: "Encrypted instant meeting",
    callHistory: "Call history",
    createCardTitle: "Create Shareable Call Link",
    createCardSub: "Set preferences to generate an encrypted meeting link",
    callType: "Call type",
    video: "Video",
    audio: "Audio",
    permissions: "Permissions",
    allowGuests: "Allow guests without account",
    requireApproval: "Require host approval",
    linkExpiry: "Link expiry",
    expiry24h: "24 hours",
    expiry7d: "7 days",
    expiryNever: "Never",
    maxParticipants: "Max participants",
    generateLink: "Generate Link",
    copy: "Copy",
    copied: "Copied",
    revoke: "Revoke",
    revoked: "Call link revoked",
    showQr: "Show QR code",
    qrModalTitle: "Share call link QR",
    qrModalSub: "Scan to join this end-to-end encrypted call.",
    activeLinksTitle: "Active Call Links",
    activeLinksSub: "Currently active shareable links",
    noActiveLinks: "No active call links yet.",
    guestEnabled: "Guest enabled",
    approvalRequired: "Approval required",
    expiresIn: "Expires in {label}",
    neverExpires: "No expiry",
    joinAsGuestTitle: "Join as Guest",
    joinAsGuestSub: "How guests see your shared meeting link",
    displayNamePlaceholder: "Display name",
    joinCall: "Join Call",
    sframeBadge: "E2EE · SFrame",
    guestJoinedMsg: "Joined encrypted call as {name}",
    guestPendingMsg: "Waiting for host approval as {name}",
    defaultLinkLabel: "Instant Encrypted Sync",
    callTabsAria: "Calls workspace mode",
    tabLinks: "Call Links",
    tabRooms: "Schedule & Join",
    close: "Close",
    missed: "Missed",
    incoming: "Incoming",
    outgoing: "Outgoing",
  },
};

export const MESSAGES_AR: StentorMessages = {
  nav: {
    primaryLabel: "التنقل الرئيسي",
    mobileLabel: "تنقل الجوال",
    chats: "المحادثات",
    calls: "المكالمات",
    broadcast: "البث",
    communities: "المجتمعات",
    settings: "الإعدادات",
    profileAccount: "الملف والحساب",
    cycleTheme: "تبديل السمة",
    back: "رجوع",
  },
  channels: {
    title: "البث",
    newChannel: "قناة جديدة",
    searchPlaceholder: "ابحث في القنوات…",
    subscribersCount: "{count} مشترك",
    latest: "الأحدث",
    viewsCount: "{count} مشاهدة",
    following: "متابَع",
    follow: "متابعة",
    muteNotifications: "كتم الإشعارات",
    unmuteNotifications: "تشغيل الإشعارات",
    copyLink: "نسخ رابط القناة",
    linkCopied: "تم نسخ رابط القناة",
    publishPost: "نشر",
    publishTitlePlaceholder: "العنوان…",
    publishBodyPlaceholder: "اكتب تحديثاً مشفراً للمشتركين…",
    emptyTitle: "لا توجد قنوات بث",
    emptyDesc: "أنشئ قناة خاصة بالمشرفين لنشر الإعلانات.",
    createModalTitle: "قناة بث جديدة",
    createModalSubtitle: "يمكن للمالكين والمشرفين فقط نشر التحديثات للمشتركين.",
    channelNameLabel: "اسم القناة",
    channelHandleLabel: "معرّف القناة",
    channelDescLabel: "الوصف",
    createSubmit: "إنشاء القناة",
    cancel: "إلغاء",
    backToChannels: "العودة إلى القنوات",
    adminOnlyNote: "النشر للمشرفين فقط",
    invalidHandleError: "استخدم 3 إلى 32 حرفاً إنجليزياً صغيراً أو أرقاماً أو شرطات.",
  },
  communities: {
    searchPlaceholder: "ابحث في المجتمعات…",
    membersCount: "{count} عضو",
    addRoom: "إضافة غرفة",
    inviteLink: "رابط الدعوة",
    inviteCopied: "تم نسخ رابط دعوة المجتمع",
    announcements: "الإعلانات",
    announcementsSub: "ملاحظات الإصدار الرسمية والتنبيهات الأمنية للقراءة فقط",
    newBadge: "{count} جديد",
    rooms: "الغرف",
    membersAndRoles: "الأعضاء والأدوار ({count})",
    activeCount: "{count} نشط",
    encryptedLabel: "مشفر من طرف إلى طرف",
    roleOwner: "المالك",
    roleAdmin: "مشرف",
    roleModerator: "مراقب",
    roleMember: "عضو",
    manageRoles: "إدارة أدوار الأعضاء",
    addRoomModalTitle: "إضافة غرفة إلى المجتمع",
    roomNameLabel: "معرّف الغرفة",
    roomDescLabel: "وصف الغرفة",
    roomEncryptedLabel: "تشفير من طرف إلى طرف (MLS)",
    createRoomSubmit: "إنشاء الغرفة",
    cancel: "إلغاء",
    backToCommunities: "العودة إلى المجتمعات",
    emptyRoomsTitle: "لا توجد غرف بعد",
    emptyRoomsDesc: "أضف غرفة مشفرة لتنظيم النقاشات.",
    bottomSearch: "بحث في المجتمع",
    bottomNewRoom: "غرفة جديدة",
    bottomNotifications: "إعدادات الإشعارات",
    bottomPreferences: "تفضيلات المجتمع",
    bottomShare: "مشاركة رابط الدعوة",
  },
  callLinks: {
    breadcrumb: "مركز المكالمات / روابط المكالمات القابلة للمشاركة",
    title: "مركز المكالمات",
    e2eeBadge: "تشفير من طرف إلى طرف",
    newCall: "مكالمة جديدة",
    createBannerTitle: "إنشاء رابط مكالمة",
    createBannerSub: "اجتماع فوري مشفر",
    callHistory: "سجل المكالمات",
    createCardTitle: "إنشاء رابط مكالمة قابل للمشاركة",
    createCardSub: "اضبط التفضيلات لإنشاء رابط اجتماع مشفر",
    callType: "نوع المكالمة",
    video: "فيديو",
    audio: "صوت",
    permissions: "الصلاحيات",
    allowGuests: "السماح للضيوف بدون حساب",
    requireApproval: "يتطلب موافقة المضيف",
    linkExpiry: "صلاحية الرابط",
    expiry24h: "24 ساعة",
    expiry7d: "7 أيام",
    expiryNever: "دائم",
    maxParticipants: "الحد الأقصى للمشاركين",
    generateLink: "إنشاء الرابط",
    copy: "نسخ",
    copied: "تم النسخ",
    revoke: "إلغاء",
    revoked: "تم إلغاء رابط المكالمة",
    showQr: "عرض رمز QR",
    qrModalTitle: "مشاركة رمز QR للمكالمة",
    qrModalSub: "امسح الرمز للانضمام إلى هذه المكالمة المشفرة.",
    activeLinksTitle: "روابط المكالمات النشطة",
    activeLinksSub: "الروابط القابلة للمشاركة النشطة حالياً",
    noActiveLinks: "لا توجد روابط مكالمات نشطة بعد.",
    guestEnabled: "متاح للضيوف",
    approvalRequired: "يتطلب موافقة",
    expiresIn: "ينتهي خلال {label}",
    neverExpires: "بدون انتهاء",
    joinAsGuestTitle: "الانضمام كضيف",
    joinAsGuestSub: "هكذا يرى الضيوف رابط الاجتماع المشترك",
    displayNamePlaceholder: "الاسم المعروض",
    joinCall: "انضم للمكالمة",
    sframeBadge: "E2EE · SFrame",
    guestJoinedMsg: "تم الانضمام للمكالمة المشفرة باسم {name}",
    guestPendingMsg: "بانتظار موافقة المضيف باسم {name}",
    defaultLinkLabel: "اجتماع فوري مشفر",
    callTabsAria: "وضع مركز المكالمات",
    tabLinks: "روابط المكالمات",
    tabRooms: "الجدولة والانضمام",
    close: "إغلاق",
    missed: "فائتة",
    incoming: "واردة",
    outgoing: "صادرة",
  },
};

export const MESSAGE_CATALOGS: Record<StentorLocale, StentorMessages> = {
  en: MESSAGES_EN,
  ar: MESSAGES_AR,
};
