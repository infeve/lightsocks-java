package com.lightsocks.socks5.handler;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;

import com.lightsocks.socks5.bean.DstServer;
import com.lightsocks.socks5.util.Protocol;

/**
 * Parses a SOCKS5 CONNECT request:
 *
 * +----+-----+-------+------+----------+----------+ |VER | CMD | RSV |
 * ATYP | DST.ADDR | DST.PORT |
 * +----+-----+-------+------+----------+----------+ | 1 | 1 | X'00' | 1 |
 * Variable | 2 |
 * +----+-----+-------+------+----------+----------+
 */
public class CRequestHandler extends ChannelInboundHandlerAdapter {

	private static final int SOCKS_VERSION = 5;
	private static final int CMD_CONNECT = 1;
	private static final int ATYP_IPV4 = 1;
	private static final int ATYP_DOMAIN = 3;
	private static final int ATYP_IPV6 = 4;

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
		parseRequest(ctx);
	}

	private void parseRequest(ChannelHandlerContext ctx) throws Exception {
		ByteBuf buf = accumulated;
		if (buf == null || buf.readableBytes() < 4) {
			return;
		}
		int idx = buf.readerIndex();
		int version = buf.getByte(idx) & 0xFF;
		if (version != SOCKS_VERSION) {
			fail(ctx, -1);
			return;
		}
		int cmd = buf.getByte(idx + 1) & 0xFF;
		int rsv = buf.getByte(idx + 2) & 0xFF;
		int atyp = buf.getByte(idx + 3) & 0xFF;
		if (rsv != 0) {
			fail(ctx, 0x01);
			return;
		}
		if (cmd != CMD_CONNECT) {
			fail(ctx, 0x07);
			return;
		}

		int addrLen;
		int headerLen;
		if (atyp == ATYP_IPV4) {
			addrLen = 4;
			headerLen = 4;
		} else if (atyp == ATYP_IPV6) {
			addrLen = 16;
			headerLen = 4;
		} else if (atyp == ATYP_DOMAIN) {
			if (buf.readableBytes() < 5) {
				return;
			}
			addrLen = buf.getByte(idx + 4) & 0xFF;
			if (addrLen == 0) {
				fail(ctx, 0x08);
				return;
			}
			headerLen = 5;
		} else {
			fail(ctx, 0x08);
			return;
		}

		int total = headerLen + addrLen + 2;
		if (buf.readableBytes() < total) {
			return;
		}

		buf.skipBytes(headerLen);
		byte[] addr = new byte[addrLen];
		buf.readBytes(addr);
		byte[] port = new byte[2];
		buf.readBytes(port);

		DstServer server = new DstServer();
		server.setAtyp((byte) atyp);
		server.setAddr(addr);
		server.setPort(port);

		ByteBuf rest = null;
		if (buf.isReadable()) {
			rest = ctx.alloc().buffer(buf.readableBytes());
			rest.writeBytes(buf);
		}
		accumulated = null;
		buf.release();

		CLeftHandler next = new CLeftHandler(server);
		ctx.pipeline().replace(this, "leftHandler", next);
		if (rest != null) {
			ChannelHandlerContext nextCtx = ctx.pipeline().context(next);
			if (nextCtx != null) {
				next.channelRead(nextCtx, rest);
			} else {
				rest.release();
			}
		}
	}

	private void fail(ChannelHandlerContext ctx, int reply) {
		if (accumulated != null) {
			accumulated.release();
			accumulated = null;
		}
		if (reply >= 0) {
			Protocol.writeSocks5Reply(ctx, reply).addListener(
					ChannelFutureListener.CLOSE);
		} else {
			ctx.close();
		}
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
		if (accumulated != null) {
			accumulated.release();
			accumulated = null;
		}
		ctx.close();
	}
}
