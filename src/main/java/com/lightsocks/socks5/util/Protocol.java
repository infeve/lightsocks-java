package com.lightsocks.socks5.util;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;

/**
 * Shared wire protocol constants and helpers.
 */
public final class Protocol {

	/** Frame header: 4 bytes plaintext length + 4 bytes ciphertext length. */
	public static final int FRAME_HEADER_LENGTH = 8;

	public static final int MAX_CONTENT_LENGTH = 1024 * 1024;

	public static final int MAX_FRAME_LENGTH = MAX_CONTENT_LENGTH
			+ FRAME_HEADER_LENGTH;

	/** Maximum amount of data buffered while the peer connection is pending. */
	public static final int MAX_PENDING_BYTES = 1024 * 1024;

	private Protocol() {
	}

	/**
	 * Writes a SOCKS5 reply. BND.ADDR is always 0.0.0.0 and BND.PORT is 0,
	 * which is acceptable for CONNECT only proxies.
	 */
	public static ChannelFuture writeSocks5Reply(ChannelHandlerContext ctx,
			int reply) {
		ByteBuf buf = ctx.alloc().buffer(10);
		buf.writeByte(0x05);
		buf.writeByte(reply);
		buf.writeByte(0x00);
		buf.writeByte(0x01);
		buf.writeInt(0);
		buf.writeShort(0);
		return ctx.writeAndFlush(buf);
	}
}
