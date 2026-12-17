package com.lightsocks.socks5.handler;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;

/**
 * Handles the SOCKS5 method negotiation (RFC 1928):
 *
 * Request: VER, NMETHODS, METHODS Response: VER, METHOD
 */
public class CHandShakeHandler extends ChannelInboundHandlerAdapter {

	private static final int SOCKS_VERSION = 5;
	private static final int METHOD_NO_AUTH = 0;

	private ByteBuf accumulated;

	@Override
	public void channelRead(ChannelHandlerContext ctx, Object msg)
			throws Exception {
		ByteBuf in = (ByteBuf) msg;
		try {
			if (accumulated == null) {
				accumulated = ctx.alloc().buffer();
			}
			accumulated.writeBytes(in);
		} finally {
			in.release();
		}

		ByteBuf buf = accumulated;
		if (buf == null || buf.readableBytes() < 2) {
			return;
		}
		int readerIndex = buf.readerIndex();
		int version = buf.getByte(readerIndex) & 0xFF;
		if (version != SOCKS_VERSION) {
			closeAndRelease(ctx);
			return;
		}
		int nmethods = buf.getByte(readerIndex + 1) & 0xFF;
		if (buf.readableBytes() < 2 + nmethods) {
			return;
		}
		buf.skipBytes(2);
		boolean noAuth = false;
		for (int i = 0; i < nmethods; i++) {
			if ((buf.readByte() & 0xFF) == METHOD_NO_AUTH) {
				noAuth = true;
			}
		}

		ByteBuf rest = null;
		if (buf.isReadable()) {
			rest = ctx.alloc().buffer(buf.readableBytes());
			rest.writeBytes(buf);
		}
		accumulated = null;
		buf.release();

		if (!noAuth) {
			ByteBuf response = ctx.alloc().buffer(2);
			response.writeByte(SOCKS_VERSION);
			response.writeByte(0xFF);
			ctx.writeAndFlush(response).addListener(
					ChannelFutureListener.CLOSE);
			if (rest != null) {
				rest.release();
			}
			return;
		}

		ByteBuf response = ctx.alloc().buffer(2);
		response.writeByte(SOCKS_VERSION);
		response.writeByte(METHOD_NO_AUTH);
		ctx.writeAndFlush(response);

		CRequestHandler next = new CRequestHandler();
		ctx.pipeline().replace(this, "requestHandler", next);
		if (rest != null) {
			ChannelHandlerContext nextCtx = ctx.pipeline().context(next);
			if (nextCtx != null) {
				next.channelRead(nextCtx, rest);
			} else {
				rest.release();
			}
		}
	}

	private void closeAndRelease(ChannelHandlerContext ctx) {
		if (accumulated != null) {
			accumulated.release();
			accumulated = null;
		}
		ctx.close();
	}

	@Override
	public void channelInactive(ChannelHandlerContext ctx) throws Exception {
		if (accumulated != null) {
			accumulated.release();
			accumulated = null;
		}
		super.channelInactive(ctx);
	}

	@Override
	public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
		cause.printStackTrace();
		closeAndRelease(ctx);
	}
}
