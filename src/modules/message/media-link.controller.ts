import { Controller, Get, NotFoundException, Param, Res, StreamableFile } from '@nestjs/common';
import { ApiExcludeController } from '@nestjs/swagger';
import type { Response } from 'express';
import { retryAfterWhenBusy, storedFileAttachment } from '../../common/storage/storage-transfer';
import { Public } from '../auth/decorators/auth.decorators';
import { attachmentDisposition, MediaLinkService } from './media-link';
import { MessageService } from './message.service';

/**
 * Serves the file a signed media link names, with no API key. The global rate limit applies. Left out of the OpenAPI
 * contract: the only way to get such a link is the MediaGet MCP tool, so no SDK calls this.
 */
@ApiExcludeController()
@Public()
@Controller('media-links')
export class MediaLinkController {
  constructor(
    private readonly links: MediaLinkService,
    private readonly messageService: MessageService,
  ) {}

  @Get(':token')
  async download(@Param('token') token: string, @Res({ passthrough: true }) res: Response): Promise<StreamableFile> {
    const link = this.links.verify(token);
    // One answer for every bad token, so the route reveals nothing.
    if (!link) throw new NotFoundException();
    const { filename } = await this.messageService.findMediaMessage(link.s, link.c, link.m);
    const { mimetype, ...source } = await this.messageService
      .getChatMedia(link.s, link.c, link.m)
      .catch(retryAfterWhenBusy(res));
    const file = storedFileAttachment(res, source, mimetype);
    // After storedFileAttachment, which writes a bare `attachment`.
    res.set({ 'Content-Disposition': attachmentDisposition(filename), 'Cache-Control': 'private, no-store' });
    return file;
  }
}
