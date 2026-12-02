CREATE TYPE "ConversationType" AS ENUM ('DIRECT', 'GROUP');
CREATE TYPE "GroupMemberStatus" AS ENUM ('PENDING', 'ACCEPTED', 'DECLINED');
CREATE TYPE "GroupRole" AS ENUM ('MEMBER', 'ADMIN');

ALTER TABLE "Conversation"
ADD COLUMN "type" "ConversationType" NOT NULL DEFAULT 'DIRECT',
ADD COLUMN "name" VARCHAR(80),
ADD COLUMN "icon" VARCHAR(16) NOT NULL DEFAULT '👥',
ADD COLUMN "color" VARCHAR(7) NOT NULL DEFAULT '#5524c8';

ALTER TABLE "ConversationMember"
ADD COLUMN "status" "GroupMemberStatus" NOT NULL DEFAULT 'ACCEPTED',
ADD COLUMN "role" "GroupRole" NOT NULL DEFAULT 'MEMBER',
ADD COLUMN "canSend" BOOLEAN NOT NULL DEFAULT true;

CREATE INDEX "ConversationMember_userId_status_idx" ON "ConversationMember"("userId", "status");
CREATE INDEX "ConversationMember_conversationId_status_idx" ON "ConversationMember"("conversationId", "status");
