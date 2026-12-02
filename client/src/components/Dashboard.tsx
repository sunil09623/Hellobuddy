import { useCallback, useEffect, useLayoutEffect, useRef, useState, type FormEvent } from 'react';
import { io, type Socket } from 'socket.io-client';
import { ArrowLeft, Ban, Bell, BellOff, Check, CornerUpLeft, Crown, Eraser, LogOut, MessageCircle, MoreVertical, Plus, Search, Send, Share2, ShieldCheck, Smile, Trash2, UserPlus, UserRoundX, X } from 'lucide-react';
import { API } from '../config';
import { createWrappedIdentity, decryptText, encryptText, ENCRYPTED_MESSAGE_PREFIX, GROUP_ENCRYPTED_MESSAGE_PREFIX, loadLocalIdentity, migrateLegacyWrappedIdentity, parseEncryptionPublicKey, pinPeerPublicKey, saveLocalIdentity, unlockWrappedIdentity, type EncryptionIdentity, type EncryptionPublicKey, type EncryptionContext, type WrappedPrivateKey } from '../e2ee';
import type { User } from '../types';
import { ProfileEditor } from './ProfileEditor';

type Receipt = { userId: string; deliveredAt: string | null; readAt: string | null };
type Reaction = { emoji: string; count: number; reactedByMe: boolean };
type ReplyPreview = { id: string; clientMessageId: string; conversationId: string; senderId: string; body: string; createdAt: string };
type Message = ReplyPreview & { replyToId?: string | null; replyTo?: ReplyPreview | null; receipts?: Receipt[]; reactions?: Reaction[] };
type ReceiptUpdate = { messageId: string; conversationId: string; userId: string; deliveredAt: string | null; readAt: string | null };
type GroupMember = { userId: string; user: User; status: 'PENDING' | 'ACCEPTED' | 'DECLINED'; role: 'MEMBER' | 'ADMIN'; canSend: boolean; joinedAt: string; clearedAt?: string | null; deletedAt?: string | null };
type Conversation = { id: string; type?: 'DIRECT' | 'GROUP'; name?: string | null; icon?: string; color?: string; unreadCount: number; members: GroupMember[]; blocked: boolean; blockedByMe: boolean; blockedMe: boolean };
type GroupInvitation = { id: string; name: string | null; icon: string; color: string; createdAt: string; admins: User[] };
type ConversationRequest = {
  id: string;
  requesterId: string;
  recipientId: string;
  initialMessage: string;
  status: 'PENDING' | 'ACCEPTED' | 'DECLINED';
  conversationId: string | null;
  createdAt?: string;
  requester: User;
  recipient: User;
};
type Block = { blocked: User };
type ChatMode = 'new' | 'incoming' | 'outgoing' | 'chat';
type SidebarView = 'chats' | 'requests' | 'blocked';
type DashboardProps = {
  user: User;
  token: string;
  loginPassword: string | null;
  onLoginPasswordConsumed: () => void;
  onUserChange: (user: User) => void;
  onTokenChange: (token: string) => void;
  onLogout: () => void;
};
const EMOJI_OPTIONS = ['👍', '❤️', '😂', '😮', '😢', '🙏', '🎉', '🔥'];
const GROUP_ICONS = ['👥', '💬', '🎉', '🚀', '🎮', '❤️', '🌟', '📚', '🏠', '💼'];
const GROUP_COLORS = ['#5524c8', '#e0447b', '#168a62', '#d46b24', '#2477c8', '#8b54c8'];

class EncryptionKeyConflictError extends Error {}

export function Dashboard({ user, token, loginPassword, onLoginPasswordConsumed, onUserChange, onTokenChange, onLogout }: DashboardProps) {
  const [people, setPeople] = useState<User[]>([]);
  const [active, setActive] = useState<User | null>(null);
  const [activeGroup, setActiveGroup] = useState<Conversation | null>(null);
  const [conversation, setConversation] = useState('');
  const [conversations, setConversations] = useState<Conversation[]>([]);
  const [requests, setRequests] = useState<ConversationRequest[]>([]);
  const [groupInvitations, setGroupInvitations] = useState<GroupInvitation[]>([]);
  const [encryptionReady, setEncryptionReady] = useState(false);
  const [encryptionError, setEncryptionError] = useState('');
  const notificationStorageKey = `hellobuddy-notifications:${user.id}`;
  const [notificationsEnabled, setNotificationsEnabled] = useState(() => window.localStorage.getItem(notificationStorageKey) !== 'false');
  const [notification, setNotification] = useState('');
  const [blocks, setBlocks] = useState<Block[]>([]);
  const [sidebarView, setSidebarView] = useState<SidebarView>('chats');
  const [chatMode, setChatMode] = useState<ChatMode>('new');
  const [selectedRequest, setSelectedRequest] = useState<ConversationRequest | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [draft, setDraft] = useState('');
  const [replyingTo, setReplyingTo] = useState<ReplyPreview | null>(null);
  const [socket, setSocket] = useState<Socket | null>(null);
  const [search, setSearch] = useState('');
  const [requestSearch, setRequestSearch] = useState('');
  const [blockedSearch, setBlockedSearch] = useState('');
  const [emojiPickerOpen, setEmojiPickerOpen] = useState(false);
  const [reactionPickerFor, setReactionPickerFor] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [profileEditorOpen, setProfileEditorOpen] = useState(false);
  const [profileShareLink, setProfileShareLink] = useState('');
  const [profileShareMessage, setProfileShareMessage] = useState('');
  const [requestBusy, setRequestBusy] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const [groupDialogMode, setGroupDialogMode] = useState<'create' | 'manage' | null>(null);
  const [groupName, setGroupName] = useState('');
  const [groupIcon, setGroupIcon] = useState(GROUP_ICONS[0]);
  const [groupColor, setGroupColor] = useState(GROUP_COLORS[0]);
  const [groupSearch, setGroupSearch] = useState('');
  const [groupPeople, setGroupPeople] = useState<User[]>([]);
  const [groupSelectedUserIds, setGroupSelectedUserIds] = useState<string[]>([]);
  const [groupActionBusy, setGroupActionBusy] = useState(false);
  const activeConversationRef = useRef('');
  const recentIncomingMessageIdsRef = useRef(new Set<string>());
  const recentIncomingRequestIdsRef = useRef(new Set<string>());
  const notificationsEnabledRef = useRef(notificationsEnabled);
  const notificationTimerRef = useRef<number | null>(null);
  const notificationAudioRef = useRef<HTMLAudioElement | null>(null);
  const notificationAudioPrimingRef = useRef(false);
  const notificationAudioPrimedRef = useRef(false);
  const longPressTimerRef = useRef<number | null>(null);
  const encryptionIdentityRef = useRef<EncryptionIdentity | null>(null);
  const peerPublicKeysRef = useRef(new Map<string, EncryptionPublicKey>());
  const peerEncryptionKeyLoadsRef = useRef(new Map<string, Promise<EncryptionPublicKey>>());
  const registeringEncryptionKeyRef = useRef(false);
  const activePeerIdRef = useRef('');
  const selectedRequestRef = useRef<ConversationRequest | null>(null);
  const searchRef = useRef(search);
  const moreMenuRef = useRef<HTMLDivElement>(null);
  const moreButtonRef = useRef<HTMLButtonElement>(null);
  const messagesContainerRef = useRef<HTMLDivElement>(null);
  const scrollToBottomRef = useRef(false);
  const draftInputRef = useRef<HTMLInputElement>(null);
  const draftTextareaRef = useRef<HTMLTextAreaElement>(null);
  const profileShareInputRef = useRef<HTMLInputElement>(null);
  const emojiPickerRef = useRef<HTMLDivElement>(null);
  const reactionPickerRef = useRef<HTMLDivElement>(null);
  const authHeaders = () => ({ Authorization: `Bearer ${token}` });

  useEffect(() => () => {
    if (longPressTimerRef.current !== null) window.clearTimeout(longPressTimerRef.current);
  }, []);

  async function initializeEncryptionIdentity(accountPassword: string | null): Promise<EncryptionIdentity | null> {
    const [storedIdentity, response] = await Promise.all([
      loadLocalIdentity(user.id),
      fetch(`${API}/api/users/me/encryption-key`, { headers: authHeaders() })
    ]);
    const data = await response.json() as { publicKey?: unknown; wrappedPrivateKey?: WrappedPrivateKey | null; error?: string };
    if (!response.ok) throw new Error(data.error || 'Unable to load your encryption key');
    const serverKey = data.publicKey === null || data.publicKey === undefined ? null : parseEncryptionPublicKey(data.publicKey);
    if (serverKey && storedIdentity &&
        serverKey.x === storedIdentity.publicKey.x &&
        serverKey.y === storedIdentity.publicKey.y &&
        (!accountPassword || data.wrappedPrivateKey?.version === 2)) {
      return storedIdentity;
    }
    if (serverKey && data.wrappedPrivateKey?.version === 2) {
      if (!accountPassword) throw new Error('Sign in again to restore secure messaging on this device.');
      const identity = await unlockWrappedIdentity(user.id, data.wrappedPrivateKey, serverKey, accountPassword);
      await saveLocalIdentity(identity);
      return identity;
    }
    if (serverKey && data.wrappedPrivateKey?.version === 1 && accountPassword) {
      let migrated: Awaited<ReturnType<typeof migrateLegacyWrappedIdentity>>;
      try {
        migrated = await migrateLegacyWrappedIdentity(
          user.id,
          data.wrappedPrivateKey,
          serverKey,
          accountPassword,
          accountPassword
        );
      } catch {
        return createAndRegisterAccountIdentity(accountPassword, true);
      }
      return registerAndStoreEncryptionIdentity(migrated.identity, migrated.wrappedPrivateKey, accountPassword);
    }
    if (!accountPassword) {
      if (serverKey) throw new Error('No saved encryption key is available in this browser. Password-based keys can be restored by signing in with the account password; social-only keys cannot be restored on a new browser.');
      return createAndRegisterAccountIdentity(crypto.randomUUID(), Boolean(data.wrappedPrivateKey));
    }
    return createAndRegisterAccountIdentity(accountPassword, Boolean(data.wrappedPrivateKey));
  }

  async function createAndRegisterAccountIdentity(accountPassword: string, replaceLegacyKey: boolean) {
    const wrapped = await createWrappedIdentity(user.id, accountPassword);
    return registerAndStoreEncryptionIdentity(wrapped.identity, wrapped.wrappedPrivateKey, accountPassword, replaceLegacyKey);
  }

  async function registerAndStoreEncryptionIdentity(
    identity: EncryptionIdentity,
    wrappedPrivateKey: WrappedPrivateKey,
    accountPassword: string,
    replaceLegacyKey = false
  ) {
    registeringEncryptionKeyRef.current = true;
    try {
      try {
        await registerEncryptionPublicKey(identity.publicKey, wrappedPrivateKey, replaceLegacyKey);
      } catch (error) {
        if (!(error instanceof EncryptionKeyConflictError)) throw error;
        const response = await fetch(`${API}/api/users/me/encryption-key`, { headers: authHeaders() });
        const data = await response.json() as { publicKey?: unknown; wrappedPrivateKey?: WrappedPrivateKey | null; error?: string };
        if (!response.ok || !data.publicKey || data.wrappedPrivateKey?.version !== 2) {
          throw new Error(data.error || 'Another device changed your encryption key. Sign in again to retry.');
        }
        const serverKey = parseEncryptionPublicKey(data.publicKey);
        const recoveredIdentity = await unlockWrappedIdentity(user.id, data.wrappedPrivateKey, serverKey, accountPassword);
        await saveLocalIdentity(recoveredIdentity);
        return recoveredIdentity;
      }
      await saveLocalIdentity(identity);
    } finally {
      registeringEncryptionKeyRef.current = false;
    }
    return identity;
  }

  async function registerEncryptionPublicKey(
    publicKey: EncryptionPublicKey,
    wrappedPrivateKey: WrappedPrivateKey,
    replaceLegacyKey = false
  ) {
    const response = await fetch(`${API}/api/users/me/encryption-key`, {
      method: 'PUT',
      headers: { ...authHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ publicKey, wrappedPrivateKey, ...(replaceLegacyKey ? { replaceLegacyKey: true } : {}) })
    });
    const data = await response.json() as { error?: string };
    if (response.status === 409) throw new EncryptionKeyConflictError(data.error || 'An account encryption key is already configured.');
    if (!response.ok) throw new Error(data.error || 'Unable to register your encryption key');
  }

  async function getPeerEncryptionKey(peerId: string) {
    const cachedKey = peerPublicKeysRef.current.get(peerId);
    if (cachedKey) return cachedKey;
    const pendingLoad = peerEncryptionKeyLoadsRef.current.get(peerId);
    if (pendingLoad) return pendingLoad;
    const load = (async () => {
      const response = await fetch(`${API}/api/users/${encodeURIComponent(peerId)}/encryption-key`, { headers: authHeaders() });
      const data = await response.json() as { publicKey?: unknown; keyVersion?: number; error?: string };
      if (!response.ok || !data.publicKey) throw new Error(data.error || 'This contact has not initialized secure messaging yet.');
      if (!Number.isInteger(data.keyVersion) || !data.keyVersion || data.keyVersion < 1) throw new Error('This contact has an invalid encryption key version.');
      const publicKey = await pinPeerPublicKey(user.id, peerId, data.publicKey, data.keyVersion);
      peerPublicKeysRef.current.set(peerId, publicKey);
      return publicKey;
    })();
    peerEncryptionKeyLoadsRef.current.set(peerId, load);
    try {
      return await load;
    } finally {
      if (peerEncryptionKeyLoadsRef.current.get(peerId) === load) peerEncryptionKeyLoadsRef.current.delete(peerId);
    }
  }

  async function decryptMessageBody(message: ReplyPreview, peerId: string): Promise<string> {
    const isGroupMessage = message.body.startsWith(GROUP_ENCRYPTED_MESSAGE_PREFIX);
    if (!isGroupMessage && !message.body.startsWith(ENCRYPTED_MESSAGE_PREFIX)) return message.body;
    const identity = encryptionIdentityRef.current;
    if (!identity) throw new Error('Secure messaging is not ready on this browser.');
    if (isGroupMessage) {
      let payload: unknown;
      try {
        payload = JSON.parse(message.body.slice(GROUP_ENCRYPTED_MESSAGE_PREFIX.length));
      } catch {
        throw new Error('This group message has an invalid encrypted envelope.');
      }
      const envelopes = typeof payload === 'object' && payload !== null && 'envelopes' in payload &&
        typeof payload.envelopes === 'object' && payload.envelopes !== null
        ? payload.envelopes as Record<string, unknown>
        : null;
      const encryptedBody = envelopes?.[user.id];
      if (typeof encryptedBody !== 'string') {
        throw new Error('This group message was not encrypted for your account.');
      }
      const peerKey = message.senderId === user.id ? identity.publicKey : await getPeerEncryptionKey(message.senderId);
      return decryptText(encryptedBody, identity, peerKey, {
        kind: 'message',
        conversationId: message.conversationId,
        clientMessageId: message.clientMessageId,
        senderId: message.senderId,
        recipientId: user.id
      });
    }
    const context: EncryptionContext = message.clientMessageId.startsWith('request-')
      ? {
          kind: 'request',
          requestId: message.clientMessageId.slice('request-'.length),
          requesterId: message.senderId,
          recipientId: message.senderId === user.id ? peerId : user.id
        }
      : {
          kind: 'message',
          conversationId: message.conversationId,
          clientMessageId: message.clientMessageId,
          senderId: message.senderId,
          recipientId: message.senderId === user.id ? peerId : user.id
        };
    return decryptText(message.body, identity, await getPeerEncryptionKey(peerId), context);
  }

  async function decryptMessage(message: Message, peerId: string): Promise<Message> {
    const [body, replyBody] = await Promise.all([
      decryptMessageBody(message, peerId),
      message.replyTo ? decryptMessageBody(message.replyTo, peerId) : Promise.resolve(null)
    ]);
    return {
      ...message,
      body,
      ...(message.replyTo && replyBody !== null ? { replyTo: { ...message.replyTo, body: replyBody } } : {})
    };
  }

  async function decryptConversationRequest(request: ConversationRequest): Promise<ConversationRequest> {
    if (!request.initialMessage.startsWith(ENCRYPTED_MESSAGE_PREFIX)) return request;
    const identity = encryptionIdentityRef.current;
    if (!identity) throw new Error('Secure messaging is not ready on this browser.');
    const body = await decryptText(
      request.initialMessage,
      identity,
      await getPeerEncryptionKey(request.requesterId === user.id ? request.recipientId : request.requesterId),
      { kind: 'request', requestId: request.id, requesterId: request.requesterId, recipientId: request.recipientId }
    );
    return { ...request, initialMessage: body };
  }

  async function encryptMessageText(plaintext: string, context: EncryptionContext, peerId: string) {
    const identity = encryptionIdentityRef.current;
    if (!identity) throw new Error('Secure messaging is not ready on this browser.');
    return encryptText(plaintext, identity, await getPeerEncryptionKey(peerId), context);
  }

  async function encryptGroupMessageText(
    plaintext: string,
    context: Extract<EncryptionContext, { kind: 'message' }>,
    recipientIds: string[]
  ) {
    const identity = encryptionIdentityRef.current;
    if (!identity) throw new Error('Secure messaging is not ready on this browser.');
    const recipients = [...new Set([...recipientIds, user.id])];
    const envelopes = await Promise.all(recipients.map(async recipientId => {
      const publicKey = recipientId === user.id ? identity.publicKey : await getPeerEncryptionKey(recipientId);
      const body = await encryptText(plaintext, identity, publicKey, { ...context, recipientId });
      return [recipientId, body] as const;
    }));
    return `${GROUP_ENCRYPTED_MESSAGE_PREFIX}${JSON.stringify({ version: 1, envelopes: Object.fromEntries(envelopes) })}`;
  }

  const loadConversations = useCallback(async () => {
    const response = await fetch(`${API}/api/conversations`, { headers: { Authorization: `Bearer ${token}` } });
    const data = await response.json() as Conversation[] | { error?: string };
    if (!response.ok || !Array.isArray(data)) throw new Error(!Array.isArray(data) ? data.error || 'Unable to load conversations' : 'Unable to load conversations');
    setConversations(data);
    return data;
  }, [token]);

  const loadRequests = useCallback(async () => {
    const response = await fetch(`${API}/api/conversation-requests`, { headers: { Authorization: `Bearer ${token}` } });
    const data = await response.json() as ConversationRequest[] | { error?: string };
    if (!response.ok || !Array.isArray(data)) throw new Error(!Array.isArray(data) ? data.error || 'Unable to load requests' : 'Unable to load requests');
    const decryptedRequests = await Promise.all(data.map(decryptConversationRequest));
    setRequests(decryptedRequests);
    return decryptedRequests;
  }, [token, user.id]);

  const loadGroupInvitations = useCallback(async () => {
    const response = await fetch(`${API}/api/groups/invitations`, { headers: { Authorization: `Bearer ${token}` } });
    const data = await response.json() as GroupInvitation[] | { error?: string };
    if (!response.ok || !Array.isArray(data)) throw new Error(!Array.isArray(data) ? data.error || 'Unable to load group invitations' : 'Unable to load group invitations');
    setGroupInvitations(data);
    return data;
  }, [token]);

  const loadBlocks = useCallback(async () => {
    const response = await fetch(`${API}/api/blocks`, { headers: { Authorization: `Bearer ${token}` } });
    const data = await response.json() as Block[] | { error?: string };
    if (!response.ok || !Array.isArray(data)) throw new Error(!Array.isArray(data) ? data.error || 'Unable to load blocked users' : 'Unable to load blocked users');
    setBlocks(data);
    return data;
  }, [token]);

  const loadPeople = useCallback(async (query: string, signal?: AbortSignal) => {
    const response = await fetch(`${API}/api/users?q=${encodeURIComponent(query)}`, { headers: { Authorization: `Bearer ${token}` }, signal });
    const data = await response.json() as User[] | { error?: string };
    if (!response.ok || !Array.isArray(data)) throw new Error(!Array.isArray(data) ? data.error || 'Unable to load contacts' : 'Unable to load contacts');
    setPeople(data);
  }, [token]);

  function getNotificationAudio() {
    if (!notificationAudioRef.current) {
      const audio = new Audio(new URL('/notification-bell.wav', window.location.href).toString());
      audio.preload = 'auto';
      notificationAudioRef.current = audio;
    }
    return notificationAudioRef.current;
  }

  function prepareNotificationAudio() {
    if (notificationAudioPrimedRef.current || notificationAudioPrimingRef.current) return;
    const audio = getNotificationAudio();
    audio.muted = true;
    audio.currentTime = 0;
    notificationAudioPrimingRef.current = true;
    void audio.play().then(() => {
      audio.pause();
      audio.currentTime = 0;
      audio.muted = false;
      notificationAudioPrimedRef.current = true;
      notificationAudioPrimingRef.current = false;
    }).catch(() => {
      audio.pause();
      audio.muted = false;
      notificationAudioPrimingRef.current = false;
      if (notificationsEnabledRef.current) setError('Could not prepare the notification sound. Check your browser audio settings.');
    });
  }

  function playNotificationSound() {
    const audio = getNotificationAudio();
    audio.pause();
    audio.currentTime = 0;
    audio.muted = false;
    void audio.play().catch(() => {
      if (notificationsEnabledRef.current) setError('Could not play the notification sound. Check your browser audio settings.');
    });
  }

  function showNotification(message: string) {
    if (!notificationsEnabledRef.current) return;
    setNotification(message);
    if (notificationTimerRef.current !== null) window.clearTimeout(notificationTimerRef.current);
    notificationTimerRef.current = window.setTimeout(() => {
      notificationTimerRef.current = null;
      setNotification('');
    }, 5000);
    playNotificationSound();
  }

  function toggleNotifications() {
    const next = !notificationsEnabled;
    notificationsEnabledRef.current = next;
    setNotificationsEnabled(next);
    try {
      window.localStorage.setItem(notificationStorageKey, String(next));
    } catch {
      setError('Unable to save your notification preference in this browser.');
    }
    if (next) {
      prepareNotificationAudio();
    } else {
      setNotification('');
      if (notificationTimerRef.current !== null) {
        window.clearTimeout(notificationTimerRef.current);
        notificationTimerRef.current = null;
      }
    }
  }

  useEffect(() => {
    activeConversationRef.current = conversation;
  }, [conversation]);

  useEffect(() => {
    selectedRequestRef.current = selectedRequest;
  }, [selectedRequest]);

  useEffect(() => {
    searchRef.current = search;
  }, [search]);

  useEffect(() => {
    notificationsEnabledRef.current = notificationsEnabled;
  }, [notificationsEnabled]);

  useEffect(() => {
    let cancelled = false;
    encryptionIdentityRef.current = null;
    setEncryptionReady(false);
    setEncryptionError('');
    const accountPassword = loginPassword;
    if (accountPassword) onLoginPasswordConsumed();
    void initializeEncryptionIdentity(accountPassword).then(identity => {
      if (cancelled) return;
      encryptionIdentityRef.current = identity;
      setEncryptionReady(Boolean(identity));
    }).catch(err => {
      if (cancelled) return;
      const message = err instanceof Error ? err.message : 'Unable to initialize secure messaging';
      setEncryptionError(message);
      setError(message);
    });
    return () => { cancelled = true; };
  }, [token, user.id]);

  useEffect(() => {
    if (!notificationsEnabled) return;
    getNotificationAudio().load();
    const prepareAudioOnInteraction = () => {
      prepareNotificationAudio();
      document.removeEventListener('pointerdown', prepareAudioOnInteraction);
      document.removeEventListener('keydown', prepareAudioOnInteraction);
    };
    document.addEventListener('pointerdown', prepareAudioOnInteraction);
    document.addEventListener('keydown', prepareAudioOnInteraction);
    return () => {
      document.removeEventListener('pointerdown', prepareAudioOnInteraction);
      document.removeEventListener('keydown', prepareAudioOnInteraction);
    };
  }, [notificationsEnabled]);

  useEffect(() => () => {
    if (notificationTimerRef.current !== null) window.clearTimeout(notificationTimerRef.current);
  }, []);

  useLayoutEffect(() => {
    if (!scrollToBottomRef.current) return;
    scrollToBottomRef.current = false;
    const container = messagesContainerRef.current;
    if (container) container.scrollTop = container.scrollHeight;
  }, [messages]);

  useLayoutEffect(() => {
    const textarea = draftTextareaRef.current;
    if (!textarea) return;
    textarea.style.height = 'auto';
    const maxHeight = 160;
    textarea.style.height = `${Math.min(textarea.scrollHeight, maxHeight)}px`;
    textarea.style.overflowY = textarea.scrollHeight > maxHeight ? 'auto' : 'hidden';
  }, [draft]);

  useEffect(() => {
    if (!moreOpen) return;
    const closeOnOutsideInteraction = (event: PointerEvent | FocusEvent) => {
      if (!moreMenuRef.current?.contains(event.target as Node)) setMoreOpen(false);
    };
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      setMoreOpen(false);
      moreButtonRef.current?.focus();
    };
    document.addEventListener('pointerdown', closeOnOutsideInteraction);
    document.addEventListener('focusin', closeOnOutsideInteraction);
    document.addEventListener('keydown', closeOnEscape);
    return () => {
      document.removeEventListener('pointerdown', closeOnOutsideInteraction);
      document.removeEventListener('focusin', closeOnOutsideInteraction);
      document.removeEventListener('keydown', closeOnEscape);
    };
  }, [moreOpen]);

  useEffect(() => {
    if (!emojiPickerOpen && !reactionPickerFor) return;
    const closeOnOutsideInteraction = (event: PointerEvent | FocusEvent) => {
      const target = event.target as Node;
      if (emojiPickerOpen && !emojiPickerRef.current?.contains(target)) setEmojiPickerOpen(false);
      if (reactionPickerFor && !reactionPickerRef.current?.contains(target)) setReactionPickerFor(null);
    };
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setEmojiPickerOpen(false);
        setReactionPickerFor(null);
      }
    };
    document.addEventListener('pointerdown', closeOnOutsideInteraction);
    document.addEventListener('focusin', closeOnOutsideInteraction);
    document.addEventListener('keydown', closeOnEscape);
    return () => {
      document.removeEventListener('pointerdown', closeOnOutsideInteraction);
      document.removeEventListener('focusin', closeOnOutsideInteraction);
      document.removeEventListener('keydown', closeOnEscape);
    };
  }, [emojiPickerOpen, reactionPickerFor]);

  useEffect(() => {
    void loadConversations().catch(err => setError(err instanceof Error ? err.message : 'Unable to load your chats'));
  }, [loadConversations]);

  useEffect(() => {
    if (!encryptionReady) return;
    void Promise.all([loadRequests(), loadBlocks(), loadGroupInvitations()])
      .catch(err => setError(err instanceof Error ? err.message : 'Unable to load your chats'));
  }, [encryptionReady, loadBlocks, loadGroupInvitations, loadRequests]);

  useEffect(() => {
    const controller = new AbortController();
    void loadPeople(search, controller.signal).catch(err => {
      if (!controller.signal.aborted) setError(err instanceof Error ? err.message : 'Unable to load contacts');
    });
    return () => controller.abort();
  }, [loadPeople, search]);

  useEffect(() => {
    if (!groupDialogMode) return;
    const controller = new AbortController();
    void fetch(`${API}/api/users?q=${encodeURIComponent(groupSearch)}`, { headers: authHeaders(), signal: controller.signal })
      .then(async response => {
        const data = await response.json() as User[] | { error?: string };
        if (!response.ok || !Array.isArray(data)) throw new Error(!Array.isArray(data) ? data.error || 'Unable to search users' : 'Unable to search users');
        setGroupPeople(data);
      })
      .catch(err => {
        if (!controller.signal.aborted) setError(err instanceof Error ? err.message : 'Unable to search users');
      });
    return () => controller.abort();
  }, [groupDialogMode, groupSearch, token]);

  useEffect(() => {
    if (!encryptionReady) return;
    const s = io(API, { auth: { token }, reconnection: true });
    setSocket(s);
    s.on('connect_error', () => setError('Live connection interrupted. Retrying automatically…'));
    s.on('connect', () => setError(''));
    s.on('message:new', (message: Message) => {
      if (message.senderId !== user.id) {
        s.emit('receipt:delivered', { messageId: message.id });
        const recentMessageIds = recentIncomingMessageIdsRef.current;
        const isNewMessage = !recentMessageIds.has(message.id);
        if (isNewMessage) {
          recentMessageIds.add(message.id);
          if (recentMessageIds.size > 500) {
            const oldestMessageId = recentMessageIds.values().next().value;
            if (oldestMessageId !== undefined) recentMessageIds.delete(oldestMessageId);
          }
          showNotification('You have a new message.');
        }
        const conversationIsVisible = message.conversationId === activeConversationRef.current && document.visibilityState === 'visible';
        if (isNewMessage && !conversationIsVisible) {
          setConversations(prev => prev.map(item => item.id === message.conversationId
            ? { ...item, unreadCount: item.unreadCount + 1 }
            : item));
        }
      }
      if (message.conversationId !== activeConversationRef.current) return;
      const peerId = activePeerIdRef.current;
      void decryptMessage(message, peerId).then(decryptedMessage => {
        setMessages(prev => prev.some(item => item.id === decryptedMessage.id || item.clientMessageId === decryptedMessage.clientMessageId)
          ? prev
          : [...prev, decryptedMessage].sort((a, b) => a.createdAt.localeCompare(b.createdAt)));
      }).catch(err => setError(err instanceof Error ? err.message : 'Unable to decrypt this message'));
    });
    s.on('receipt:update', (update: ReceiptUpdate) => {
      if (update.userId === user.id && update.readAt) {
        setConversations(prev => prev.map(item => item.id === update.conversationId
          ? { ...item, unreadCount: Math.max(0, item.unreadCount - 1) }
          : item));
      }
      setMessages(prev => prev.map(item => {
        if (item.id !== update.messageId) return item;
        const receipts = item.receipts || [];
        const hasReceipt = receipts.some(receipt => receipt.userId === update.userId);
        return {
          ...item,
          receipts: hasReceipt
            ? receipts.map(receipt => receipt.userId === update.userId ? { ...receipt, deliveredAt: update.deliveredAt, readAt: update.readAt } : receipt)
            : [...receipts, { userId: update.userId, deliveredAt: update.deliveredAt, readAt: update.readAt }]
        };
      }));
    });
    s.on('reaction:update', (update: { messageId: string; reactions: Reaction[] }) => {
      setMessages(prev => prev.map(message => message.id === update.messageId
        ? { ...message, reactions: update.reactions }
        : message));
    });
    s.on('encryption:key:update', (event: { userId: string; keyVersion: number }) => {
      if (event.userId === user.id) {
        if (registeringEncryptionKeyRef.current) return;
        encryptionIdentityRef.current = null;
        activeConversationRef.current = '';
        setActive(null);
        setActiveGroup(null);
        setConversation('');
        setSelectedRequest(null);
        setChatMode('new');
        setMessages([]);
        setEncryptionReady(false);
        setEncryptionError('');
        void initializeEncryptionIdentity(null).then(identity => {
          encryptionIdentityRef.current = identity;
          setEncryptionReady(Boolean(identity));
          if (identity) {
            void Promise.all([loadConversations(), loadRequests(), loadBlocks()])
              .catch(err => setError(err instanceof Error ? err.message : 'Unable to refresh account data'));
          }
        }).catch(err => {
          const message = err instanceof Error ? err.message : 'Unable to refresh your account encryption key';
          setEncryptionError(message);
          setError(message);
        });
        return;
      }
      peerPublicKeysRef.current.delete(event.userId);
      activeConversationRef.current = '';
      setActive(null);
      setActiveGroup(null);
      setConversation('');
      setSelectedRequest(null);
      setChatMode('new');
      setMessages([]);
      void Promise.all([getPeerEncryptionKey(event.userId), loadConversations(), loadRequests()])
        .catch(err => setError(err instanceof Error ? err.message : 'Unable to refresh a contact encryption key'));
    });
    s.on('conversation:cleared', (event: { conversationId: string }) => {
      setConversations(prev => prev.map(item => item.id === event.conversationId ? { ...item, unreadCount: 0 } : item));
      if (activeConversationRef.current === event.conversationId) setMessages([]);
    });
    s.on('conversation:deleted', (event: { conversationId: string }) => {
      setConversations(prev => prev.filter(item => item.id !== event.conversationId));
      setRequests(prev => prev.filter(request => request.conversationId !== event.conversationId));
      if (activeConversationRef.current === event.conversationId) {
        setActive(null);
        setActiveGroup(null);
        setConversation('');
        setMessages([]);
        setSelectedRequest(null);
        setChatMode('new');
      }
      setMoreOpen(false);
      void loadRequests().catch(err => setError(err instanceof Error ? err.message : 'Unable to refresh conversation requests'));
    });
    s.on('conversation:restored', () => {
      void loadConversations().catch(err => setError(err instanceof Error ? err.message : 'Unable to refresh conversations'));
    });
    s.on('request:new', (event: { request: ConversationRequest }) => {
      peerPublicKeysRef.current.delete(event.request.requesterId);
      void decryptConversationRequest(event.request).then(request => {
        setRequests(prev => [request, ...prev.filter(existing => existing.id !== request.id)]);
      }).catch(err => setError(err instanceof Error ? err.message : 'Unable to decrypt this conversation request'));
      const recentRequestIds = recentIncomingRequestIdsRef.current;
      if (event.request.recipientId === user.id && event.request.status === 'PENDING' && !recentRequestIds.has(event.request.id)) {
        recentRequestIds.add(event.request.id);
        if (recentRequestIds.size > 500) {
          const oldestRequestId = recentRequestIds.values().next().value;
          if (oldestRequestId !== undefined) recentRequestIds.delete(oldestRequestId);
        }
        showNotification(`New conversation request from ${event.request.requester.username}.`);
      }
    });
    s.on('request:update', (update: { requestId: string; status: string; conversationId?: string; message?: Message }) => {
      const requestStatus = update.status === 'DECLINED' ? 'DECLINED' : update.status as ConversationRequest['status'];
      setRequests(prev => prev.map(request => request.id === update.requestId
        ? { ...request, status: requestStatus === 'DECLINED' && request.requesterId === user.id ? 'PENDING' : requestStatus, conversationId: update.conversationId || request.conversationId }
        : request));
      const request = selectedRequestRef.current;
      if (request?.id !== update.requestId) return;
      if (update.status === 'ACCEPTED' && update.conversationId) {
        setSelectedRequest({ ...request, status: 'ACCEPTED', conversationId: update.conversationId });
        const person = request.requesterId === user.id ? request.recipient : request.requester;
        void showConversation(person, update.conversationId, update.message ? [update.message] : undefined);
      } else if (update.status === 'DECLINED' && request.requesterId === user.id) {
        setSelectedRequest({ ...request, status: 'PENDING' });
      } else if (update.status === 'DECLINED') {
        setSelectedRequest(null);
        setChatMode('new');
      }
    });
    s.on('group:invitation:new', () => {
      void loadGroupInvitations().catch(err => setError(err instanceof Error ? err.message : 'Unable to refresh group invitations'));
      showNotification('You have a new group invitation.');
    });
    s.on('group:invitation:update', () => {
      void Promise.all([loadGroupInvitations(), loadConversations()])
        .catch(err => setError(err instanceof Error ? err.message : 'Unable to refresh group invitations'));
    });
    s.on('group:updated', (event: { conversationId: string }) => {
      void Promise.all([loadConversations(), loadGroupInvitations()])
        .then(([updatedConversations]) => {
          if (activeConversationRef.current !== event.conversationId) return;
          const updatedGroup = updatedConversations.find(item => item.id === event.conversationId && item.type === 'GROUP');
          if (updatedGroup) {
            setActiveGroup(updatedGroup);
          } else {
            setActiveGroup(null);
            setConversation('');
            setMessages([]);
            setError('You are no longer a member of this group.');
          }
        })
        .catch(err => setError(err instanceof Error ? err.message : 'Unable to refresh group details'));
    });
    s.on('group:member:removed', (event: { conversationId: string }) => {
      if (activeConversationRef.current === event.conversationId) {
        activeConversationRef.current = '';
        setActiveGroup(null);
        setConversation('');
        setMessages([]);
        setError('You were removed from this group.');
      }
      void loadConversations().catch(err => setError(err instanceof Error ? err.message : 'Unable to refresh groups'));
    });
    s.on('block:update', () => {
      void Promise.all([loadBlocks(), loadConversations(), loadRequests(), loadPeople(searchRef.current)])
        .catch(err => setError(err instanceof Error ? err.message : 'Unable to refresh blocked users'));
    });
    return () => { s.disconnect(); setSocket(null); };
  }, [encryptionReady, loadBlocks, loadConversations, loadGroupInvitations, loadPeople, loadRequests, token, user.id]);

  async function restoreConversation(conversationId: string) {
    try {
      const response = await fetch(`${API}/api/conversations/${conversationId}/restore`, {
        method: 'POST',
        headers: authHeaders()
      });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || 'Unable to restore conversation');
      return true;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to restore conversation');
      return false;
    }
  }

  async function showConversation(person: User, conversationId: string, prefetchedMessages?: Message[]) {
    activePeerIdRef.current = person.id;
    setActive(person);
    setActiveGroup(null);
    setChatMode('chat');
    setSelectedRequest(null);
    setConversation(conversationId);
    setReactionPickerFor(null);
    setReplyingTo(null);
    setEmojiPickerOpen(false);
    setError('');
    setConversations(prev => {
      const existing = prev.find(item => item.id === conversationId);
      return [{
        ...(existing || { blocked: false, blockedByMe: false, blockedMe: false }),
        id: conversationId,
        unreadCount: 0,
        members: [
          { userId: user.id, user, status: 'ACCEPTED', role: 'MEMBER', canSend: true, joinedAt: new Date().toISOString() },
          { userId: person.id, user: person, status: 'ACCEPTED', role: 'MEMBER', canSend: true, joinedAt: new Date().toISOString() }
        ]
      }, ...prev.filter(item => item.id !== conversationId)];
    });
    socket?.emit('conversation:join', { conversationId });
    if (prefetchedMessages) {
      if (prefetchedMessages.length) scrollToBottomRef.current = true;
      try {
        setMessages(await Promise.all(prefetchedMessages.map(message => decryptMessage(message, person.id))));
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to decrypt this message');
      }
      return;
    }
    setMessages([]);
    try {
      const [historyResponse] = await Promise.all([
        fetch(`${API}/api/conversations/${conversationId}/messages`, { headers: authHeaders() }),
        getPeerEncryptionKey(person.id).catch(() => null)
      ]);
      const historyData = await historyResponse.json() as Message[] | { error?: string };
      if (!historyResponse.ok || !Array.isArray(historyData)) throw new Error(!Array.isArray(historyData) ? historyData.error || 'Unable to load chat history' : 'Unable to load chat history');
      if (historyData.length) scrollToBottomRef.current = true;
      const decryptedMessages = await Promise.all(historyData.map(message => decryptMessage(message, person.id)));
      setMessages(decryptedMessages);
      const unread = decryptedMessages.filter(message => message.senderId !== user.id && !(message.receipts || []).find(receipt => receipt.userId === user.id)?.readAt).map(message => message.id);
      if (unread.length) socket?.emit('receipt:read', { messageIds: unread });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Chat load failed');
    }
  }

  async function openGroup(group: Conversation) {
    if (group.type !== 'GROUP' || !group.members.some(member => member.userId === user.id && member.status === 'ACCEPTED')) return;
    activePeerIdRef.current = '';
    setActive(null);
    setActiveGroup(group);
    setChatMode('chat');
    setSelectedRequest(null);
    setConversation(group.id);
    setMessages([]);
    setDraft('');
    setReplyingTo(null);
    setReactionPickerFor(null);
    setEmojiPickerOpen(false);
    setError('');
    setConversations(prev => [group, ...prev.filter(item => item.id !== group.id)]);
    socket?.emit('conversation:join', { conversationId: group.id });
    try {
      const response = await fetch(`${API}/api/conversations/${group.id}/messages`, { headers: authHeaders() });
      const data = await response.json() as Message[] | { error?: string };
      if (!response.ok || !Array.isArray(data)) throw new Error(!Array.isArray(data) ? data.error || 'Unable to load group history' : 'Unable to load group history');
      if (data.length) scrollToBottomRef.current = true;
      const decryptedMessages = await Promise.all(data.map(message => decryptMessage(message, '')));
      setMessages(decryptedMessages);
      const unread = decryptedMessages.filter(message =>
        message.senderId !== user.id && !(message.receipts || []).find(receipt => receipt.userId === user.id)?.readAt
      ).map(message => message.id);
      if (unread.length) socket?.emit('receipt:read', { messageIds: unread });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load group history');
    }
  }

  function startGroupCreation() {
    setGroupName('');
    setGroupIcon(GROUP_ICONS[0]);
    setGroupColor(GROUP_COLORS[0]);
    setGroupSearch('');
    setGroupSelectedUserIds([]);
    setGroupDialogMode('create');
  }

  function openGroupSettings() {
    if (!activeGroup) return;
    setGroupName(activeGroup.name || '');
    setGroupIcon(activeGroup.icon || GROUP_ICONS[0]);
    setGroupColor(activeGroup.color || GROUP_COLORS[0]);
    setGroupSearch('');
    setGroupSelectedUserIds([]);
    setGroupDialogMode('manage');
    setMoreOpen(false);
  }

  function toggleGroupUser(userId: string) {
    setGroupSelectedUserIds(prev => prev.includes(userId) ? prev.filter(id => id !== userId) : [...prev, userId]);
  }

  async function refreshGroupState(groupId: string) {
    const updatedConversations = await loadConversations();
    const updatedGroup = updatedConversations.find(item => item.id === groupId && item.type === 'GROUP');
    if (activeConversationRef.current !== groupId) return;
    if (updatedGroup) {
      setActiveGroup(updatedGroup);
    } else {
      activeConversationRef.current = '';
      setActiveGroup(null);
      setConversation('');
      setMessages([]);
      setError('You are no longer a member of this group.');
    }
  }

  async function createGroup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!groupName.trim() || !groupSelectedUserIds.length || groupActionBusy) return;
    setGroupActionBusy(true);
    try {
      const response = await fetch(`${API}/api/groups`, {
        method: 'POST',
        headers: { ...authHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: groupName.trim(), icon: groupIcon, color: groupColor, memberIds: groupSelectedUserIds })
      });
      const data = await response.json() as Conversation | { error?: string };
      if (!response.ok || !('id' in data)) throw new Error(!('id' in data) ? data.error || 'Unable to create group' : 'Unable to create group');
      setGroupDialogMode(null);
      await openGroup(data);
      void Promise.all([loadConversations(), loadGroupInvitations()])
        .catch(err => setError(err instanceof Error ? err.message : 'Unable to refresh group data'));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create group');
    } finally {
      setGroupActionBusy(false);
    }
  }

  async function saveGroupDetails(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!activeGroup || !groupName.trim() || groupActionBusy) return;
    setGroupActionBusy(true);
    try {
      const response = await fetch(`${API}/api/groups/${activeGroup.id}`, {
        method: 'PATCH',
        headers: { ...authHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: groupName.trim(), icon: groupIcon, color: groupColor })
      });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || 'Unable to update group');
      await refreshGroupState(activeGroup.id);
      setGroupDialogMode(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update group');
    } finally {
      setGroupActionBusy(false);
    }
  }

  async function inviteGroupMembers() {
    if (!activeGroup || !groupSelectedUserIds.length || groupActionBusy) return;
    setGroupActionBusy(true);
    try {
      const response = await fetch(`${API}/api/groups/${activeGroup.id}/invitations`, {
        method: 'POST',
        headers: { ...authHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ userIds: groupSelectedUserIds })
      });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || 'Unable to invite group members');
      setGroupSelectedUserIds([]);
      setGroupSearch('');
      await refreshGroupState(activeGroup.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to invite group members');
    } finally {
      setGroupActionBusy(false);
    }
  }

  async function updateGroupMember(member: GroupMember, changes: { role?: 'ADMIN' | 'MEMBER'; canSend?: boolean }) {
    if (!activeGroup || groupActionBusy) return;
    setGroupActionBusy(true);
    try {
      const response = await fetch(`${API}/api/groups/${activeGroup.id}/members/${encodeURIComponent(member.userId)}`, {
        method: 'PATCH',
        headers: { ...authHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify(changes)
      });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || 'Unable to update group member');
      await refreshGroupState(activeGroup.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update group member');
    } finally {
      setGroupActionBusy(false);
    }
  }

  async function removeGroupMember(member: GroupMember) {
    if (!activeGroup || groupActionBusy) return;
    setGroupActionBusy(true);
    try {
      const response = await fetch(`${API}/api/groups/${activeGroup.id}/members/${encodeURIComponent(member.userId)}`, {
        method: 'DELETE',
        headers: authHeaders()
      });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || 'Unable to remove group member');
      await refreshGroupState(activeGroup.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to remove group member');
    } finally {
      setGroupActionBusy(false);
    }
  }

  async function respondToGroupInvitation(invitation: GroupInvitation, accept: boolean) {
    if (groupActionBusy) return;
    setGroupActionBusy(true);
    try {
      const response = await fetch(`${API}/api/groups/${invitation.id}/invitation-response`, {
        method: 'POST',
        headers: { ...authHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ accept })
      });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || 'Unable to respond to group invitation');
      const updatedInvitations = await loadGroupInvitations();
      if (accept) {
        const updatedConversations = await loadConversations();
        const group = updatedConversations.find(item => item.id === invitation.id);
        if (group) await openGroup(group);
      } else {
        setGroupInvitations(updatedInvitations);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to respond to group invitation');
    } finally {
      setGroupActionBusy(false);
    }
  }

  async function openChat(person: User) {
    activePeerIdRef.current = person.id;
    setActive(person);
    setActiveGroup(null);
    setMessages([]);
    setConversation('');
    setSelectedRequest(null);
    setDraft('');
    setReplyingTo(null);
    setError('');
    const existing = conversations.find(item => item.members.some(member => member.userId === person.id));
    if (existing) {
      const currentMember = existing.members.find(member => member.userId === user.id);
      if (currentMember?.deletedAt && !(await restoreConversation(existing.id))) return;
      await showConversation(person, existing.id);
      return;
    }
    const request = requests.find(item =>
      (item.requesterId === user.id && item.recipientId === person.id) ||
      (item.requesterId === person.id && item.recipientId === user.id)
    );
    if (request?.status === 'ACCEPTED' && request.conversationId) {
      if (!(await restoreConversation(request.conversationId))) return;
      await showConversation(person, request.conversationId);
    } else if (request?.status === 'PENDING' && request.recipientId === user.id) {
      setSelectedRequest(request);
      setChatMode('incoming');
    } else if (request) {
      setSelectedRequest(request);
      setChatMode('outgoing');
    } else {
      setChatMode('new');
    }
  }

  async function openRequest(request: ConversationRequest) {
    const person = request.requesterId === user.id ? request.recipient : request.requester;
    activePeerIdRef.current = person.id;
    setSidebarView('requests');
    setActive(person);
    setActiveGroup(null);
    setSelectedRequest(request);
    if (request.status === 'ACCEPTED' && request.conversationId) {
      if (!(await restoreConversation(request.conversationId))) return;
      await showConversation(person, request.conversationId);
    } else {
      setConversation('');
      setMessages([]);
      setChatMode(request.recipientId === user.id ? 'incoming' : 'outgoing');
    }
  }

  async function sendRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!active || !draft.trim() || requestBusy || !encryptionReady) return;
    setRequestBusy(true);
    try {
      const requestId = crypto.randomUUID();
      const initialMessage = await encryptMessageText(draft.trim(), {
        kind: 'request',
        requestId,
        requesterId: user.id,
        recipientId: active.id
      }, active.id);
      const response = await fetch(`${API}/api/conversation-requests`, {
        method: 'POST',
        headers: { ...authHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ requestId, recipientId: active.id, initialMessage })
      });
      const data = await response.json() as ConversationRequest | { error?: string; request?: ConversationRequest };
      if (!response.ok || !('id' in data)) throw new Error(!('id' in data) ? data.error || 'Unable to send conversation request' : 'Unable to send conversation request');
      const decryptedRequest = await decryptConversationRequest(data);
      setSelectedRequest(decryptedRequest);
      setRequests(prev => [decryptedRequest, ...prev.filter(request => request.id !== decryptedRequest.id)]);
      setChatMode('outgoing');
      setDraft('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to send conversation request');
    } finally {
      setRequestBusy(false);
    }
  }

  async function acceptRequest() {
    if (!selectedRequest || !active || requestBusy) return;
    const requestId = selectedRequest.id;
    const person = active;
    setRequestBusy(true);
    try {
      const response = await fetch(`${API}/api/conversation-requests/${requestId}/accept`, {
        method: 'POST',
        headers: authHeaders()
      });
      const data = await response.json() as { conversation?: { id: string }; message?: Message; error?: string };
      if (!response.ok || !data.conversation) {
        const [latestRequests, latestConversations] = await Promise.all([loadRequests(), loadConversations()]);
        const existingConversation = latestConversations.find(item => item.members.some(member => member.userId === person.id));
        if (existingConversation) {
          await showConversation(person, existingConversation.id);
          return;
        }
        if (!latestRequests.some(request => request.id === requestId && request.status === 'PENDING')) {
          setSelectedRequest(null);
          setChatMode('new');
          setError(data.error === 'Conversation request not found' ? 'This conversation request is no longer available.' : data.error || 'Conversation request is no longer pending.');
          return;
        }
        throw new Error(data.error || 'Unable to accept conversation request');
      }
      if (data.message) {
        setRequests(prev => prev.map(request => request.id === requestId
          ? { ...request, status: 'ACCEPTED', conversationId: data.conversation!.id }
          : request));
      }
      await showConversation(person, data.conversation.id, data.message ? [data.message] : undefined);
      void Promise.all([loadRequests(), loadConversations()])
        .catch(err => setError(err instanceof Error ? err.message : 'Unable to refresh conversations'));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to accept conversation request');
    } finally {
      setRequestBusy(false);
    }
  }

  async function declineRequest() {
    if (!selectedRequest || requestBusy) return;
    setRequestBusy(true);
    try {
      const response = await fetch(`${API}/api/conversation-requests/${selectedRequest.id}/decline`, {
        method: 'POST',
        headers: authHeaders()
      });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || 'Unable to decline conversation request');
      setRequests(prev => prev.map(request => request.id === selectedRequest.id
        ? { ...request, status: request.requesterId === user.id ? 'PENDING' : 'DECLINED' }
        : request));
      setSelectedRequest(null);
      setChatMode('new');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to decline conversation request');
    } finally {
      setRequestBusy(false);
    }
  }

  async function send(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const activeGroupMember = activeGroup?.members.find(member => member.userId === user.id);
    if (!draft.trim() || (!active && !activeGroup) || !conversation || !socket || isBlockedByMe || !encryptionReady || (activeGroup && !activeGroupMember?.canSend)) return;
    const body = draft.trim(), clientMessageId = crypto.randomUUID();
    const reply = replyingTo;
    const peerId = active?.id || '';
    let encryptedBody: string;
    try {
      if (activeGroup) {
        encryptedBody = await encryptGroupMessageText(body, {
          kind: 'message',
          conversationId: conversation,
          clientMessageId,
          senderId: user.id,
          recipientId: user.id
        }, activeGroup.members.filter(member => member.status === 'ACCEPTED').map(member => member.userId));
      } else if (active) {
        encryptedBody = await encryptMessageText(body, {
          kind: 'message',
          conversationId: conversation,
          clientMessageId,
          senderId: user.id,
          recipientId: active.id
        }, active.id);
      } else {
        throw new Error('Choose a conversation before sending a message.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to encrypt this message');
      return;
    }
    const optimistic: Message = { id: `temp-${clientMessageId}`, clientMessageId, conversationId: conversation, senderId: user.id, body, createdAt: new Date().toISOString(), replyToId: reply?.id ?? null, replyTo: reply };
    scrollToBottomRef.current = true;
    setMessages(prev => [...prev, optimistic]); setDraft(''); setReplyingTo(null);
    socket.emit('message:send', { clientMessageId, conversationId: conversation, body: encryptedBody, replyToId: reply?.id }, async (ack: { ok: boolean; message?: Message; error?: string }) => {
      if (ack.ok && ack.message) {
        try {
          const decryptedMessage = await decryptMessage(ack.message, peerId);
          setMessages(prev => prev.map(message => message.clientMessageId === clientMessageId ? decryptedMessage : message));
        } catch (err) {
          setMessages(prev => prev.filter(message => message.clientMessageId !== clientMessageId));
          setError(err instanceof Error ? err.message : 'Unable to decrypt the sent message');
          setDraft(body);
          setReplyingTo(reply);
        }
      } else {
        setMessages(prev => prev.filter(message => message.clientMessageId !== clientMessageId));
        setError(ack.error || 'Message failed. Please retry.');
        setDraft(body);
        setReplyingTo(reply);
      }
    });
  }

  const activeConversation = conversations.find(item => item.id === conversation);
  const activeGroupMember = activeGroup?.members.find(member => member.userId === user.id);
  const groupSendingDisabled = Boolean(activeGroup && !activeGroupMember?.canSend);
  const isBlockedByMe = active ? blocks.some(block => block.blocked.id === active.id) || Boolean(activeConversation?.blockedByMe) : false;
  const isBlockedByPeer = Boolean(active && activeConversation?.blockedMe);
  const isBlocked = Boolean(active && (isBlockedByMe || isBlockedByPeer));

  async function clearChat() {
    if (!conversation || requestBusy) return;
    setRequestBusy(true);
    try {
      const response = await fetch(`${API}/api/conversations/${conversation}/messages`, { method: 'DELETE', headers: authHeaders() });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || 'Unable to clear chat');
      setMessages([]);
      setReplyingTo(null);
      setMoreOpen(false);
      setError('Chat cleared from your account.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to clear chat');
    } finally {
      setRequestBusy(false);
    }
  }

  async function deleteChat() {
    if (!conversation || requestBusy) return;
    const conversationId = conversation;
    setRequestBusy(true);
    try {
      const response = await fetch(`${API}/api/conversations/${conversationId}`, { method: 'DELETE', headers: authHeaders() });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || 'Unable to delete chat');
      setConversations(prev => prev.filter(item => item.id !== conversationId));
      setRequests(prev => prev.filter(request => request.conversationId !== conversationId));
      setActive(null);
      setActiveGroup(null);
      setConversation('');
      setMessages([]);
      setSelectedRequest(null);
      setChatMode('new');
      setMoreOpen(false);
      setError('Conversation deleted for both users. Send a new request to chat again.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete chat');
    } finally {
      setRequestBusy(false);
    }
  }

  function toggleReaction(messageId: string, emoji: string) {
    if (!socket) return;
    setReactionPickerFor(null);
    socket.emit('reaction:toggle', { messageId, emoji }, (ack: { ok: boolean; error?: string }) => {
      if (!ack.ok) setError(ack.error || 'Unable to update reaction');
    });
  }

  function startLongPressReaction(messageId: string) {
    if (longPressTimerRef.current !== null) window.clearTimeout(longPressTimerRef.current);
    longPressTimerRef.current = window.setTimeout(() => {
      setReactionPickerFor(messageId);
      longPressTimerRef.current = null;
    }, 500);
  }

  function clearLongPressTimer() {
    if (longPressTimerRef.current === null) return;
    window.clearTimeout(longPressTimerRef.current);
    longPressTimerRef.current = null;
  }

  function replyToMessage(message: Message) {
    setReplyingTo({
      id: message.id,
      clientMessageId: message.clientMessageId,
      conversationId: message.conversationId,
      senderId: message.senderId,
      body: message.body,
      createdAt: message.createdAt
    });
    setReactionPickerFor(null);
    draftTextareaRef.current?.focus();
  }

  function insertEmoji(emoji: string) {
    const input = draftTextareaRef.current ?? draftInputRef.current;
    const start = input?.selectionStart ?? draft.length;
    const end = input?.selectionEnd ?? start;
    if (draft.length - (end - start) + emoji.length > 4000) return;
    setDraft(value => value.slice(0, start) + emoji + value.slice(end));
    setEmojiPickerOpen(false);
    requestAnimationFrame(() => {
      input?.focus();
      input?.setSelectionRange(start + emoji.length, start + emoji.length);
    });
  }

  async function toggleBlock() {
    if (!active || requestBusy) return;
    setRequestBusy(true);
    try {
      const response = await fetch(isBlockedByMe ? `${API}/api/blocks/${encodeURIComponent(active.id)}` : `${API}/api/blocks`, {
        method: isBlockedByMe ? 'DELETE' : 'POST',
        headers: isBlockedByMe ? authHeaders() : { ...authHeaders(), 'Content-Type': 'application/json' },
        ...(!isBlockedByMe ? { body: JSON.stringify({ userId: active.id }) } : {})
      });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || (isBlockedByMe ? 'Unable to unblock user' : 'Unable to block user'));
      if (isBlockedByMe) reflectUnblock(active.id);
      await Promise.all([loadBlocks(), loadConversations(), loadRequests(), loadPeople(search)]);
      setMoreOpen(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update block settings');
    } finally {
      setRequestBusy(false);
    }
  }

  async function unblock(person: User) {
    try {
      const response = await fetch(`${API}/api/blocks/${encodeURIComponent(person.id)}`, { method: 'DELETE', headers: authHeaders() });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error || 'Unable to unblock user');
      reflectUnblock(person.id);
      await Promise.all([loadBlocks(), loadConversations(), loadPeople(search)]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to unblock user');
    }
  }

  function reflectUnblock(personId: string) {
    setBlocks(prev => prev.filter(block => block.blocked.id !== personId));
    setConversations(prev => prev.map(item => {
      if (!item.members.some(member => member.userId === personId)) return item;
      return { ...item, blockedByMe: false, blocked: item.blockedMe };
    }));
  }

  async function shareProfile() {
    const url = new URL(window.location.origin);
    url.searchParams.set('profile', user.username);
    const link = url.toString();
    const localOnly = ['localhost', '127.0.0.1', '::1'].includes(window.location.hostname);
    if (!localOnly && typeof navigator.share === 'function') {
      try {
        await navigator.share({ title: `${user.firstName || user.username} on HeyBuddy`, text: 'Connect with me on HeyBuddy.', url: link });
        return;
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
      }
    }
    setProfileShareLink(link);
    setProfileShareMessage(localOnly ? 'This localhost link only works on this device.' : '');
  }

  async function copyProfileLink() {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard access is unavailable');
      await navigator.clipboard.writeText(profileShareLink);
      const localOnly = ['localhost', '127.0.0.1', '::1'].includes(window.location.hostname);
      setProfileShareMessage(localOnly ? 'Copied. This localhost link only works on this device.' : 'Profile link copied.');
    } catch {
      profileShareInputRef.current?.focus();
      profileShareInputRef.current?.select();
      setProfileShareMessage('Select and copy the link to share it.');
    }
  }

  useEffect(() => {
    if (!active || !conversation || document.visibilityState !== 'visible') return;
    const markRead = () => {
      if (document.visibilityState !== 'visible') return;
      const ids = messages.filter(message => message.conversationId === conversation && message.senderId !== user.id && !(message.receipts || []).find(receipt => receipt.userId === user.id)?.readAt).map(message => message.id);
      if (ids.length) socket?.emit('receipt:read', { messageIds: ids });
    };
    markRead(); document.addEventListener('visibilitychange', markRead);
    return () => document.removeEventListener('visibilitychange', markRead);
  }, [active, conversation, messages, socket, user.id]);

  const incomingRequests = requests.filter(request => request.recipientId === user.id && request.status === 'PENDING');
  const outgoingRequests = requests.filter(request => request.requesterId === user.id);
  const filteredGroupInvitations = groupInvitations.filter(invitation =>
    `${invitation.name || ''} ${invitation.admins.map(admin => admin.username).join(' ')}`.toLowerCase().includes(requestSearch.trim().toLowerCase())
  );
  const requestQuery = requestSearch.trim().toLowerCase();
  const filteredIncomingRequests = incomingRequests.filter(request => request.requester.username.toLowerCase().includes(requestQuery));
  const filteredOutgoingRequests = outgoingRequests.filter(request => request.recipient.username.toLowerCase().includes(requestQuery));
  const blockedQuery = blockedSearch.trim().toLowerCase();
  const filteredBlocks = blocks.filter(block => block.blocked.username.toLowerCase().includes(blockedQuery));
  const knownContactIds = new Set([
    ...conversations
      .filter(item => item.type !== 'GROUP' && !item.members.find(member => member.userId === user.id)?.deletedAt)
      .flatMap(item => item.members.filter(member => member.userId !== user.id).map(member => member.userId)),
    ...outgoingRequests.filter(request => request.status === 'PENDING').map(request => request.recipientId)
  ]);
  const visibleContacts = search.trim() ? people : people.filter(person => knownContactIds.has(person.id));
  const visibleGroups = conversations.filter(item => item.type === 'GROUP');
  const status = (message: Message) => {
    if (message.senderId !== user.id) return null;
    const receipts = message.receipts || [];
    if (receipts.some(receipt => receipt.readAt)) return <span className="ticks read" title="Read">✓✓</span>;
    if (receipts.some(receipt => receipt.deliveredAt)) return <span className="ticks" title="Delivered">✓✓</span>;
    return <span className="ticks" title="Sent">✓</span>;
  };

  if (profileEditorOpen) return <ProfileEditor user={user} token={token} onCancel={() => setProfileEditorOpen(false)} onUserChange={onUserChange} onTokenChange={onTokenChange}/>;

  return (
    <main className={`layout ${active || activeGroup ? 'mobile-chat-open' : ''}`}>
      <aside className="sidebar">
        <div className="brand"><span className="brand-mark"><MessageCircle size={29} strokeWidth={2.6}/></span><b>HeyBuddy</b><button type="button" className={`notification-toggle ${notificationsEnabled ? 'enabled' : ''}`} aria-label={notificationsEnabled ? 'Disable notifications' : 'Enable notifications'} aria-pressed={notificationsEnabled} title={notificationsEnabled ? 'Notifications enabled' : 'Notifications disabled'} onClick={toggleNotifications}>{notificationsEnabled ? <Bell size={19}/> : <BellOff size={19}/>}</button><button type="button" className="logout-toggle" aria-label="Log out" title="Log out" onClick={onLogout}><LogOut size={18}/></button></div>
        {!encryptionReady && !encryptionError && <div className="encryption-status" role="status">Setting up secure messaging…</div>}
        {encryptionError && <div className="encryption-warning" role="alert">{encryptionError}</div>}
        <div className="profile-row">
          <button type="button" className="avatar profile-avatar profile-avatar-trigger" style={{ backgroundColor: user.avatarColor || '#5524c8' }} aria-label="Edit profile" title="Edit profile" onClick={() => setProfileEditorOpen(true)}>
            {user.avatarData ? <img src={user.avatarData} alt=""/> : `${user.firstName?.trim().charAt(0) || ''}${user.lastName?.trim().charAt(0) || ''}`.toUpperCase() || user.username[0]?.toUpperCase()}
          </button>
          <div className="profile-info"><strong>{user.username}</strong><small><i className="online-dot"/>Online</small></div>
          <button type="button" className="profile-share-icon" aria-label="Share profile" title="Share profile" onClick={() => void shareProfile()}><Share2 size={17}/></button>
        </div>
        {profileShareLink && <div className="profile-share-panel" role="dialog" aria-label="Share your profile">
          <div className="profile-share-heading">
            <strong>Share your profile</strong>
            <button type="button" aria-label="Close share profile" onClick={() => {setProfileShareLink('');setProfileShareMessage('');}}><X size={16}/></button>
          </div>
          <p>Anyone with this link can view your username, name, and profile photo.</p>
          {['localhost', '127.0.0.1', '::1'].includes(window.location.hostname) && <small className="profile-share-warning">Open HeyBuddy using a shared URL before sending this link to other devices.</small>}
          <div className="profile-share-copy-row">
            <input ref={profileShareInputRef} aria-label="Profile link" title="Click to copy your profile link" value={profileShareLink} readOnly onFocus={event => event.currentTarget.select()} onClick={() => void copyProfileLink()}/>
            <button type="button" onClick={() => void copyProfileLink()}>Copy</button>
          </div>
          {profileShareMessage && <small role="status">{profileShareMessage}</small>}
        </div>}
        <div className="sidebar-nav">
          <button className={sidebarView === 'chats' ? 'nav-active' : 'nav-button'} onClick={() => setSidebarView('chats')}><MessageCircle size={18}/> Chats</button>
          <button className={sidebarView === 'requests' ? 'nav-active' : 'nav-button'} onClick={() => setSidebarView('requests')}><UserRoundX size={18}/> Requests{incomingRequests.length + groupInvitations.length > 0 && <span className="nav-badge">{incomingRequests.length + groupInvitations.length}</span>}</button>
          <button className={`nav-blocked ${sidebarView === 'blocked' ? 'selected' : ''}`} onClick={() => setSidebarView('blocked')}><Ban size={18}/> Blocked users</button>
        </div>
        {sidebarView === 'chats' ? <>
          <label className="search-box">
            <Search size={17} aria-hidden="true"/>
            <input className="search" aria-label="Search contacts" placeholder="Search by name, phone, or email…" value={search} onChange={event => setSearch(event.target.value)}/>
          </label>
          <div className="contacts-heading groups-heading">
            <span>Groups</span>
            <button type="button" className="group-create-trigger" onClick={startGroupCreation} disabled={!encryptionReady} title="Create a group"><Plus size={15}/>New group</button>
          </div>
          <div className="group-list">
            {visibleGroups.map(group => <button type="button" className={`person group-person ${activeGroup?.id === group.id ? 'selected' : ''}`} key={group.id} onClick={() => void openGroup(group)}>
              <span className="group-avatar" style={{ backgroundColor: group.color || GROUP_COLORS[0] }}>{group.icon || GROUP_ICONS[0]}</span>
              <span className="person-text"><strong>{group.name || 'Unnamed group'}</strong><small>{group.members.filter(member => member.status === 'ACCEPTED').length} members</small></span>
              {group.unreadCount > 0 && <span className="person-unread-badge" aria-label={`${group.unreadCount} unread messages`}>{group.unreadCount > 99 ? '99+' : group.unreadCount}</span>}
            </button>)}
            {!visibleGroups.length && <div className="group-empty">Create a group to start chatting with multiple people.</div>}
          </div>
          <div className="contacts-heading"><span>Contacts</span><span className="contact-count">{visibleContacts.length}</span></div>
          <div className="people">
            {visibleContacts.map((person, index) => {
              const personConversation = conversations.find(item => item.type !== 'GROUP' && item.members.some(member => member.userId === person.id));
              const unreadCount = personConversation?.unreadCount || 0;
              return <button className={`person ${active?.id === person.id ? 'selected' : ''}`} key={person.id} onClick={() => void openChat(person)} disabled={!encryptionReady} title={!encryptionReady ? 'Setting up secure messaging' : undefined}>
                <div className={`avatar avatar-tone-${index % 4}`}>{person.username[0]?.toUpperCase()}</div>
                <div className="person-text"><strong>{person.username}</strong><small>{personConversation ? 'Open conversation' : 'Start a conversation'}</small></div>
                {unreadCount > 0 && <span className="person-unread-badge" aria-label={`${unreadCount} unread messages`}>{unreadCount > 99 ? '99+' : unreadCount}</span>}
                <span className="person-arrow"><MessageCircle size={16}/></span>
              </button>;
            })}
            {!visibleContacts.length && <div className="no-people">{search ? 'No contacts match your search.' : 'Chats and sent requests will appear here. Search for someone to start a conversation.'}</div>}
          </div>
        </> : sidebarView === 'requests' ? <div className="sidebar-list request-list">
          <label className="search-box sidebar-search">
            <Search size={17} aria-hidden="true"/>
            <input className="search" aria-label="Search conversation requests" placeholder="Search incoming and sent…" value={requestSearch} onChange={event => setRequestSearch(event.target.value)}/>
          </label>
          {(groupInvitations.length > 0 || requestQuery) && <section className="request-group">
            <div className="contacts-heading"><span>Group invitations</span><span className="contact-count">{filteredGroupInvitations.length}</span></div>
            {filteredGroupInvitations.map(invitation => <div className="group-invitation-person" key={invitation.id}>
              <span className="group-avatar" style={{ backgroundColor: invitation.color }}>{invitation.icon}</span>
              <span className="person-text"><strong>{invitation.name || 'Unnamed group'}</strong><small>Invited by {invitation.admins.map(admin => admin.username).join(', ') || 'a group admin'}</small></span>
              <span className="group-invitation-actions">
                <button type="button" aria-label={`Accept ${invitation.name || 'group'} invitation`} title="Accept invitation" onClick={() => void respondToGroupInvitation(invitation, true)} disabled={groupActionBusy}><Check size={16}/></button>
                <button type="button" aria-label={`Decline ${invitation.name || 'group'} invitation`} title="Decline invitation" onClick={() => void respondToGroupInvitation(invitation, false)} disabled={groupActionBusy}><X size={16}/></button>
              </span>
            </div>)}
            {!filteredGroupInvitations.length && <div className="no-people request-empty">No group invitations match your search.</div>}
          </section>}
          <section className="request-group">
            <div className="contacts-heading"><span>Incoming</span><span className="contact-count">{filteredIncomingRequests.length}</span></div>
            {filteredIncomingRequests.map(request => <button className={`person request-person ${selectedRequest?.id === request.id ? 'selected' : ''}`} key={request.id} onClick={() => void openRequest(request)}>
              <div className="avatar avatar-tone-2">{request.requester.username[0]?.toUpperCase()}</div>
              <div className="person-text"><strong>{request.requester.username}</strong><small>Wants to start a conversation</small></div>
            </button>)}
            {!filteredIncomingRequests.length && <div className="no-people request-empty">{requestQuery ? 'No incoming requests match your search.' : 'No incoming requests.'}</div>}
          </section>
          <section className="request-group">
            <div className="contacts-heading"><span>Sent</span><span className="contact-count">{filteredOutgoingRequests.length}</span></div>
            {filteredOutgoingRequests.map(request => <button className={`person request-person ${selectedRequest?.id === request.id ? 'selected' : ''}`} key={request.id} onClick={() => void openRequest(request)}>
              <div className="avatar avatar-tone-0">{request.recipient.username[0]?.toUpperCase()}</div>
              <div className="person-text"><strong>{request.recipient.username}</strong><small className={`request-status ${request.status.toLowerCase()}`}>{request.status === 'ACCEPTED' ? 'Accepted' : 'Pending'}</small></div>
            </button>)}
            {!filteredOutgoingRequests.length && <div className="no-people request-empty">{requestQuery ? 'No sent requests match your search.' : 'No sent requests.'}</div>}
          </section>
        </div> : <div className="sidebar-list">
          <label className="search-box sidebar-search">
            <Search size={17} aria-hidden="true"/>
            <input className="search" aria-label="Search blocked users" placeholder="Search blocked users…" value={blockedSearch} onChange={event => setBlockedSearch(event.target.value)}/>
          </label>
          <div className="contacts-heading"><span>Blocked users</span><span className="contact-count">{filteredBlocks.length}</span></div>
          {filteredBlocks.map(block => <div className="blocked-person" key={block.blocked.id}>
            <div className="avatar avatar-tone-3">{block.blocked.username[0]?.toUpperCase()}</div>
            <strong>{block.blocked.username}</strong>
            <button type="button" onClick={() => void unblock(block.blocked)} aria-label={`Unblock ${block.blocked.username}`} title="Unblock user"><ShieldCheck size={16}/></button>
          </div>)}
          {!filteredBlocks.length && <div className="no-people">{blockedQuery ? 'No blocked users match your search.' : 'You have not blocked anyone.'}</div>}
        </div>}
      </aside>
      {notification && <div className="toast notification-toast" role="status">{notification}</div>}
      <section className={`chat ${activeGroup ? 'group-chat' : ''}`}>
        <header className="chathead">
          {activeGroup ? <>
            <button className="back" onClick={() => {setActiveGroup(null);setConversation('');setMessages([]);}} aria-label="Back to groups"><ArrowLeft size={20}/></button>
            <span className="group-avatar group-header-avatar" style={{ backgroundColor: activeGroup.color || GROUP_COLORS[0] }}>{activeGroup.icon || GROUP_ICONS[0]}</span>
            <div className="chat-contact"><strong>{activeGroup.name || 'Unnamed group'}</strong><small>{activeGroup.members.filter(member => member.status === 'ACCEPTED').length} members</small></div>
            <div className="chat-actions">
              {activeGroupMember?.role === 'ADMIN' && <button type="button" aria-label="Manage group" title="Manage group" onClick={openGroupSettings}><UserPlus size={18}/></button>}
              <div className="more-wrap" ref={moreMenuRef}>
                <button ref={moreButtonRef} type="button" aria-label="Group options" aria-haspopup="menu" aria-expanded={moreOpen} title="Group options" onClick={() => setMoreOpen(value => !value)}><MoreVertical size={20}/></button>
                {moreOpen && <div className="chat-menu" role="menu" aria-label="Group options">
                  {activeGroupMember?.role === 'ADMIN' && <button type="button" role="menuitem" onClick={openGroupSettings}><UserPlus size={16}/>Manage group</button>}
                  {!activeGroupMember?.canSend && <span className="group-muted-label">Sending is disabled for your account.</span>}
                </div>}
              </div>
            </div>
          </> : active ? <>
            <button className="back" onClick={() => setActive(null)} aria-label="Back to contacts"><ArrowLeft size={20}/></button>
            <div className="avatar avatar-active">{active.username[0].toUpperCase()}</div>
            <div className="chat-contact"><strong>{active.username}</strong><small>{chatMode === 'chat' ? 'Conversation' : chatMode === 'incoming' ? 'Conversation request' : chatMode === 'outgoing' ? 'Message sent' : 'New conversation'}</small></div>
            <div className="chat-actions">
              <div className="more-wrap" ref={moreMenuRef}>
                <button ref={moreButtonRef} type="button" aria-label="More options" aria-haspopup="menu" aria-expanded={moreOpen} title="More options" onClick={() => setMoreOpen(value => !value)}><MoreVertical size={20}/></button>
                {moreOpen && <div className="chat-menu" role="menu" aria-label="Conversation options">
                  <button type="button" role="menuitem" onClick={() => void toggleBlock()} disabled={requestBusy}>{isBlockedByMe ? <ShieldCheck size={16}/> : <Ban size={16}/>} {isBlockedByMe ? 'Unblock' : 'Block'}</button>
                  {chatMode === 'chat' && conversation && <>
                    <button type="button" role="menuitem" onClick={() => void clearChat()} disabled={requestBusy}><Eraser size={16}/>Clear</button>
                    <button type="button" role="menuitem" className="chat-menu-delete" onClick={() => void deleteChat()} disabled={requestBusy}><Trash2 size={16}/>Delete</button>
                  </>}
                </div>}
              </div>
            </div>
          </> : <div className="chat-welcome"><MessageCircle size={19}/><span>Choose a contact or group to start chatting</span></div>}
        </header>
        {activeGroup && chatMode === 'chat' ? <>
          {!activeGroupMember?.canSend && <div className="group-muted-notice" role="status">An admin has disabled sending messages for you in this group.</div>}
          <div className="messages" id="messages" ref={messagesContainerRef}>
            {messages.length > 0 && <div className="date-divider"><span>Group conversation</span></div>}
            {messages.map(message => {
              const replySender = activeGroup.members.find(member => member.userId === message.replyTo?.senderId)?.user.username || 'Group member';
              return <div className={`bubble ${message.senderId === user.id ? 'mine' : 'theirs'}`} id={`message-${message.id}`} key={message.id}
                onPointerDown={event => {
                  if (event.pointerType === 'touch' && !message.id.startsWith('temp-')) startLongPressReaction(message.id);
                }}
                onPointerUp={clearLongPressTimer}
                onPointerLeave={clearLongPressTimer}
                onPointerCancel={clearLongPressTimer}
                onContextMenu={event => {
                  event.preventDefault();
                  if (!message.id.startsWith('temp-')) setReactionPickerFor(message.id);
                }}>
                {message.replyTo && <button type="button" className="reply-quote" onClick={() => document.getElementById(`message-${message.replyTo?.id}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' })}>
                  <strong>{message.replyTo.senderId === user.id ? 'You' : replySender}</strong><span>{message.replyTo.body}</span>
                </button>}
                <div>{message.body}</div>
                <footer>
                  <div className="reaction-summary">
                  {(message.reactions || []).map(reaction => <button type="button" className={`reaction-chip ${reaction.reactedByMe ? 'selected' : ''}`} key={reaction.emoji} aria-label={`${reaction.emoji}, ${reaction.count} reactions`} title={reaction.reactedByMe ? 'Remove your reaction' : 'Add your reaction'} onClick={() => toggleReaction(message.id, reaction.emoji)}>
                    <span>{reaction.emoji}</span><small>{reaction.count}</small>
                  </button>)}
                  </div>
                  <span className="message-meta">{new Date(message.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}{status(message)}</span>
                </footer>
                <div className="bubble-actions">
                  <button type="button" className="bubble-action" aria-label="Reply to message" title="Reply" onClick={() => replyToMessage(message)} disabled={message.id.startsWith('temp-')}><CornerUpLeft size={15}/></button>
                  <div className="reaction-control" ref={reactionPickerFor === message.id ? reactionPickerRef : null}>
                    <button type="button" className="bubble-action" aria-label="Add reaction" aria-expanded={reactionPickerFor === message.id} title="Add reaction" disabled={message.id.startsWith('temp-')} onClick={() => setReactionPickerFor(current => current === message.id ? null : message.id)}><Smile size={15}/></button>
                    {reactionPickerFor === message.id && <div className="reaction-picker" role="group" aria-label="Choose a reaction">
                      {EMOJI_OPTIONS.map(emoji => <button type="button" key={emoji} aria-label={`React with ${emoji}`} onClick={() => toggleReaction(message.id, emoji)}>{emoji}</button>)}
                    </div>}
                  </div>
                </div>
              </div>;
            })}
            {!messages.length && <div className="conversation-empty"><div className="emptyicon"><MessageCircle size={34}/></div><strong>Welcome to {activeGroup.name || 'the group'}</strong><span>Messages are end-to-end encrypted for group members.</span></div>}
          </div>
          {replyingTo && <div className="replying-to">
            <CornerUpLeft size={17}/>
            <div><strong>Replying to {replyingTo.senderId === user.id ? 'yourself' : activeGroup.members.find(member => member.userId === replyingTo.senderId)?.user.username || 'group member'}</strong><span>{replyingTo.body}</span></div>
            <button type="button" aria-label="Cancel reply" onClick={() => setReplyingTo(null)}><X size={17}/></button>
          </div>}
          <form className="composer" onSubmit={send}>
            <div className="composer-emoji" ref={emojiPickerRef}>
              <button type="button" className="emoji-toggle" aria-label="Choose emoji" aria-expanded={emojiPickerOpen} onClick={() => setEmojiPickerOpen(value => !value)} disabled={groupSendingDisabled}><Smile size={19}/></button>
              {emojiPickerOpen && <div className="emoji-picker" role="group" aria-label="Choose an emoji">
                {EMOJI_OPTIONS.map(emoji => <button type="button" className="emoji-option" key={emoji} aria-label={`Insert ${emoji}`} onClick={() => insertEmoji(emoji)}>{emoji}</button>)}
              </div>}
            </div>
            <textarea
              ref={draftTextareaRef}
              value={draft}
              onChange={event => setDraft(event.target.value)}
              onKeyDown={event => {
                if (event.key !== 'Enter' || event.shiftKey || event.nativeEvent.isComposing || window.matchMedia('(max-width: 720px)').matches) return;
                event.preventDefault();
                event.currentTarget.form?.requestSubmit();
              }}
              placeholder={groupSendingDisabled ? 'Sending is disabled by a group admin' : 'Message the group…'}
              maxLength={4000}
              aria-label="Message the group"
              rows={1}
              disabled={groupSendingDisabled}
            />
            <button aria-label="Send group message" disabled={!draft.trim() || groupSendingDisabled || !encryptionReady}><Send size={18}/><span>Send</span></button>
          </form>
        </> : active && chatMode === 'chat' ? <>
          {isBlocked && <div className="blocked-notice"><Ban size={17}/><span>{isBlockedByMe
            ? 'You blocked this user. Unblock them to resume messaging.'
            : 'You are blocked by this user. Messages will be sent but not delivered unless they unblock you.'}</span></div>}
          <div className="messages" id="messages" ref={messagesContainerRef}>
            {messages.length > 0 && <div className="date-divider"><span>Conversation</span></div>}
            {messages.map(message => <div className={`bubble ${message.senderId === user.id ? 'mine' : 'theirs'}`} id={`message-${message.id}`} key={message.id}
              onPointerDown={event => {
                if (event.pointerType === 'touch' && !message.id.startsWith('temp-')) startLongPressReaction(message.id);
              }}
              onPointerUp={clearLongPressTimer}
              onPointerLeave={clearLongPressTimer}
              onPointerCancel={clearLongPressTimer}
              onContextMenu={event => {
                event.preventDefault();
                if (!message.id.startsWith('temp-')) setReactionPickerFor(message.id);
              }}>
              {message.replyTo && <button type="button" className="reply-quote" onClick={() => document.getElementById(`message-${message.replyTo?.id}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' })}>
                <strong>{message.replyTo.senderId === user.id ? 'You' : active.username}</strong><span>{message.replyTo.body}</span>
              </button>}
              <div>{message.body}</div>
              <footer>
                <div className="reaction-summary">
                {(message.reactions || []).map(reaction => <button type="button" className={`reaction-chip ${reaction.reactedByMe ? 'selected' : ''}`} key={reaction.emoji} aria-label={`${reaction.emoji}, ${reaction.count} reactions`} title={reaction.reactedByMe ? 'Remove your reaction' : 'Add your reaction'} onClick={() => toggleReaction(message.id, reaction.emoji)}>
                  <span>{reaction.emoji}</span><small>{reaction.count}</small>
                </button>)}
                </div>
                <span className="message-meta">{new Date(message.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}{status(message)}</span>
              </footer>
              <div className="bubble-actions">
                <button type="button" className="bubble-action" aria-label="Reply to message" title="Reply" onClick={() => replyToMessage(message)} disabled={message.id.startsWith('temp-')}><CornerUpLeft size={15}/></button>
                <div className="reaction-control" ref={reactionPickerFor === message.id ? reactionPickerRef : null}>
                  <button type="button" className="bubble-action" aria-label="Add reaction" aria-expanded={reactionPickerFor === message.id} title="Add reaction" disabled={message.id.startsWith('temp-')} onClick={() => setReactionPickerFor(current => current === message.id ? null : message.id)}><Smile size={15}/></button>
                  {reactionPickerFor === message.id && <div className="reaction-picker" role="group" aria-label="Choose a reaction">
                    {EMOJI_OPTIONS.map(emoji => <button type="button" key={emoji} aria-label={`React with ${emoji}`} onClick={() => toggleReaction(message.id, emoji)}>{emoji}</button>)}
                  </div>}
                </div>
              </div>
            </div>)}
            {!messages.length && <div className="conversation-empty"><div className="emptyicon"><MessageCircle size={34}/></div><strong>Say hello to {active.username}</strong><span>Your conversation starts here.</span></div>}
          </div>
          {replyingTo && <div className="replying-to">
            <CornerUpLeft size={17}/>
            <div><strong>Replying to {replyingTo.senderId === user.id ? 'yourself' : active.username}</strong><span>{replyingTo.body}</span></div>
            <button type="button" aria-label="Cancel reply" onClick={() => setReplyingTo(null)}><X size={17}/></button>
          </div>}
          <form className="composer" onSubmit={send}>
            <div className="composer-emoji" ref={emojiPickerRef}>
              <button type="button" className="emoji-toggle" aria-label="Choose emoji" aria-expanded={emojiPickerOpen} onClick={() => setEmojiPickerOpen(value => !value)} disabled={isBlocked}><Smile size={19}/></button>
              {emojiPickerOpen && <div className="emoji-picker" role="group" aria-label="Choose an emoji">
                {EMOJI_OPTIONS.map(emoji => <button type="button" className="emoji-option" key={emoji} aria-label={`Insert ${emoji}`} onClick={() => insertEmoji(emoji)}>{emoji}</button>)}
              </div>}
            </div>
            <textarea
              ref={draftTextareaRef}
              value={draft}
              onChange={event => setDraft(event.target.value)}
              onKeyDown={event => {
                if (event.key !== 'Enter' || event.shiftKey || event.nativeEvent.isComposing || window.matchMedia('(max-width: 720px)').matches) return;
                event.preventDefault();
                event.currentTarget.form?.requestSubmit();
              }}
              placeholder={isBlockedByMe ? 'Unblock to send messages' : isBlockedByPeer ? 'Message will be delivered if unblocked' : 'Type a message…'}
              maxLength={4000}
              aria-label="Type a message"
              rows={1}
              disabled={isBlockedByMe}
            />
            <button aria-label="Send message" disabled={!draft.trim() || isBlockedByMe || !encryptionReady}><Send size={18}/><span>Send</span></button>
          </form>
        </> : active && chatMode === 'outgoing' && selectedRequest ? <>
          <div className="messages" id="messages">
            <div className="bubble mine request-message">
              <div>{selectedRequest.initialMessage}</div>
              <footer><span className="message-meta">
                {selectedRequest.createdAt && new Date(selectedRequest.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                <span className="ticks" title="Sent">✓</span>
              </span></footer>
            </div>
            {selectedRequest.status === 'PENDING' && <div className="request-waiting" role="status">Waiting for {active.username} to accept your request.</div>}
          </div>
          <form className="composer outgoing-request-composer" onSubmit={event => event.preventDefault()}>
            <div className="composer-emoji">
              <button type="button" className="emoji-toggle" aria-label="Emoji unavailable until request is accepted" disabled><Smile size={19}/></button>
            </div>
            <textarea aria-label="Message" placeholder={`You can send messages when ${active.username} accepts.`} rows={1} disabled/>
            <button type="button" aria-label="Message sent" disabled><Check size={18}/><span>Sent</span></button>
          </form>
        </> : active && chatMode === 'incoming' && selectedRequest ? <div className="request-state">
          <div className="emptyicon"><MessageCircle size={38}/></div>
          <h2>Conversation request</h2>
          <p><strong>{active.username}</strong> wants to start a conversation.</p>
          <p className="request-private">Accept to view their first message and begin chatting. No conversation is created unless you accept.</p>
          <div className="request-actions">
            <button type="button" className="request-accept" onClick={() => void acceptRequest()} disabled={requestBusy}><Check size={17}/>{requestBusy ? 'Working…' : 'Accept'}</button>
            <button type="button" className="request-decline" onClick={() => void declineRequest()} disabled={requestBusy}><X size={17}/>Decline</button>
          </div>
        </div> : active ? <div className="new-request-state">
          <div className="request-intro"><div className="emptyicon"><MessageCircle size={36}/></div><h2>Say hello to {active.username}</h2><p>Your first message will be sent as a conversation request. Chat starts only after they accept.</p></div>
          <form className="request-composer" onSubmit={sendRequest}>
            <div className="request-input-row">
              <div className="composer-emoji" ref={emojiPickerRef}>
                <button type="button" className="emoji-toggle" aria-label="Choose emoji" aria-expanded={emojiPickerOpen} onClick={() => setEmojiPickerOpen(value => !value)}><Smile size={19}/></button>
                {emojiPickerOpen && <div className="emoji-picker" role="group" aria-label="Choose an emoji">
                  {EMOJI_OPTIONS.map(emoji => <button type="button" className="emoji-option" key={emoji} aria-label={`Insert ${emoji}`} onClick={() => insertEmoji(emoji)}>{emoji}</button>)}
                </div>}
              </div>
              <input ref={draftInputRef} value={draft} onChange={event => setDraft(event.target.value)} placeholder="Write your first message…" maxLength={4000} aria-label={`Message ${active.username}`} required/>
            </div>
            <button aria-label="Send conversation request" disabled={!draft.trim() || requestBusy || !encryptionReady}><Send size={18}/><span>{requestBusy ? 'Sending…' : 'Send request'}</span></button>
          </form>
        </div> : <div className="empty">
          <div className="emptyicon"><MessageCircle size={42}/></div>
          <h2>Your conversations</h2>
          <p>Search for a contact and send your first message.</p>
        </div>}
        {error && <div className="toast" onClick={() => setError('')}>{error} · dismiss</div>}
      </section>
      {groupDialogMode && <div className="group-dialog-backdrop" role="presentation" onMouseDown={event => {
        if (event.target === event.currentTarget && !groupActionBusy) setGroupDialogMode(null);
      }}>
        <section className="group-dialog" role="dialog" aria-modal="true" aria-labelledby="group-dialog-title">
          <header className="group-dialog-header">
            <div><h2 id="group-dialog-title">{groupDialogMode === 'create' ? 'Create a group' : 'Manage group'}</h2><p>{groupDialogMode === 'create' ? 'Choose a name, icon, and invite people.' : 'Update group details and members.'}</p></div>
            <button type="button" aria-label="Close group dialog" onClick={() => setGroupDialogMode(null)} disabled={groupActionBusy}><X size={19}/></button>
          </header>
          <form id={groupDialogMode === 'create' ? 'group-create-form' : undefined} className="group-dialog-form" onSubmit={groupDialogMode === 'create' ? createGroup : saveGroupDetails}>
            <label className="group-name-field">Group name
              <input autoFocus value={groupName} onChange={event => setGroupName(event.target.value)} maxLength={80} required placeholder="e.g. Weekend plans"/>
            </label>
            <div className="group-appearance">
              <fieldset>
                <legend>Icon</legend>
                <div className="group-icon-options">
                  {GROUP_ICONS.map(icon => <button type="button" key={icon} className={groupIcon === icon ? 'selected' : ''} aria-label={`Use ${icon} group icon`} aria-pressed={groupIcon === icon} onClick={() => setGroupIcon(icon)}>{icon}</button>)}
                </div>
              </fieldset>
              <fieldset>
                <legend>Color</legend>
                <div className="group-color-options">
                  {GROUP_COLORS.map(color => <button type="button" key={color} className={groupColor === color ? 'selected' : ''} style={{ backgroundColor: color }} aria-label={`Use ${color} group color`} aria-pressed={groupColor === color} onClick={() => setGroupColor(color)}/>)}
                </div>
              </fieldset>
            </div>
            {groupDialogMode === 'manage' && <button className="group-save-button" type="submit" disabled={!groupName.trim() || groupActionBusy}>{groupActionBusy ? 'Saving…' : 'Save group details'}</button>}
          </form>
          <section className="group-member-editor">
            <h3>{groupDialogMode === 'create' ? 'Invite people' : 'Members'}</h3>
            {groupDialogMode === 'manage' && activeGroup && <div className="group-managed-members">
              {activeGroup.members.filter(member => member.status === 'ACCEPTED').map(member => <div className="group-managed-member" key={member.userId}>
                <span className="avatar avatar-tone-1">{member.user.username[0]?.toUpperCase()}</span>
                <span className="person-text"><strong>{member.user.username}{member.userId === user.id ? ' (you)' : ''}</strong><small>{member.role === 'ADMIN' ? 'Admin' : member.canSend ? 'Member' : 'Read-only'}</small></span>
                {member.role === 'ADMIN' && <Crown size={16} className="group-admin-icon" aria-label="Group admin"/>}
                {activeGroupMember?.role === 'ADMIN' && member.userId !== user.id && <div className="group-member-actions">
                  <button type="button" onClick={() => void updateGroupMember(member, { role: member.role === 'ADMIN' ? 'MEMBER' : 'ADMIN' })} disabled={groupActionBusy} title={member.role === 'ADMIN' ? 'Remove admin role' : 'Make admin'}>{member.role === 'ADMIN' ? 'Remove admin' : 'Make admin'}</button>
                  <button type="button" onClick={() => void updateGroupMember(member, { canSend: !member.canSend })} disabled={groupActionBusy} title={member.canSend ? 'Disable sending' : 'Allow sending'}>{member.canSend ? 'Mute' : 'Unmute'}</button>
                  <button type="button" className="remove-group-member" onClick={() => void removeGroupMember(member)} disabled={groupActionBusy} title="Remove from group" aria-label={`Remove ${member.user.username}` }><X size={15}/></button>
                </div>}
              </div>)}
              {activeGroup.members.some(member => member.status === 'PENDING') && <div className="group-pending-list">
                <strong>Invited</strong>
                {activeGroup.members.filter(member => member.status === 'PENDING').map(member => <span key={member.userId}>{member.user.username} · awaiting acceptance</span>)}
              </div>}
            </div>}
            {(groupDialogMode === 'create' || activeGroupMember?.role === 'ADMIN') && <>
              <label className="search-box group-search-box">
                <Search size={16} aria-hidden="true"/>
                <input className="search" aria-label="Search users to invite" placeholder="Search people…" value={groupSearch} onChange={event => setGroupSearch(event.target.value)}/>
              </label>
              <div className="group-candidate-list">
                {groupPeople
                  .filter(person => person.id !== user.id && !(groupDialogMode === 'manage' && activeGroup?.members.some(member => member.userId === person.id && member.status !== 'DECLINED')))
                  .map(person => <button type="button" className={`group-candidate ${groupSelectedUserIds.includes(person.id) ? 'selected' : ''}`} key={person.id} onClick={() => toggleGroupUser(person.id)}>
                    <span className="avatar avatar-tone-2">{person.username[0]?.toUpperCase()}</span>
                    <span className="person-text"><strong>{person.username}</strong><small>{person.firstName} {person.lastName}</small></span>
                    {groupSelectedUserIds.includes(person.id) && <Check size={17}/>}
                  </button>)}
                {!groupPeople.some(person => person.id !== user.id && !(groupDialogMode === 'manage' && activeGroup?.members.some(member => member.userId === person.id && member.status !== 'DECLINED'))) && <div className="group-candidates-empty">No people found. Try another search.</div>}
              </div>
              {groupDialogMode === 'manage' && <button type="button" className="group-save-button" onClick={() => void inviteGroupMembers()} disabled={!groupSelectedUserIds.length || groupActionBusy}>{groupActionBusy ? 'Working…' : `Invite ${groupSelectedUserIds.length || ''} ${groupSelectedUserIds.length === 1 ? 'person' : 'people'}`}</button>}
            </>}
          </section>
          {groupDialogMode === 'create' && <footer className="group-dialog-footer">
            <span>{groupSelectedUserIds.length} selected</span>
            <button type="button" onClick={() => setGroupDialogMode(null)} disabled={groupActionBusy}>Cancel</button>
            <button type="submit" form="group-create-form" disabled={!groupName.trim() || !groupSelectedUserIds.length || groupActionBusy}>{groupActionBusy ? 'Creating…' : 'Create group'}</button>
          </footer>}
        </section>
      </div>}
    </main>
  );
}
