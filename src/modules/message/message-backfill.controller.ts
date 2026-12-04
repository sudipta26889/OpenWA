import { Body, Controller, HttpCode, HttpStatus, Param, Post } from '@nestjs/common';
import { ApiExcludeController } from '@nestjs/swagger';
import { ApiKeyCapability } from '../auth/api-key-permissions';
import { Capability, RequireRole } from '../auth/decorators/auth.decorators';
import { ApiKeyRole } from '../auth/entities/api-key.entity';
import { BackfillMessagesDto } from './dto/backfill-messages.dto';
import { BackfillResult, MessageBackfillService } from './message-backfill.service';

/**
 * An operator's tool for the gap an outage leaves. Not @ChatScoped, so a chat-restricted key is refused. Left out of
 * the OpenAPI contract: it is run by hand, and no SDK calls it.
 */
@ApiExcludeController()
@Controller('sessions/:sessionId/messages')
export class MessageBackfillController {
  constructor(private readonly backfills: MessageBackfillService) {}

  @Post('backfill')
  @HttpCode(HttpStatus.OK)
  @RequireRole(ApiKeyRole.OPERATOR)
  // It reads WhatsApp and writes only the gateway's own store.
  @Capability(ApiKeyCapability.MESSAGES_READ)
  backfill(@Param('sessionId') sessionId: string, @Body() dto: BackfillMessagesDto): Promise<BackfillResult> {
    return this.backfills.backfill(sessionId, dto);
  }
}
