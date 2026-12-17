package com.lightsocks.socks5.handler;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;

import com.lightsocks.socks5.Server;
import com.lightsocks.socks5.util.Protocol;

/**
 * Reads the IV sent by the client for the server to client direction and
 * installs the destination-address handler.
 */
public class SIVHandler extends ChannelInboundHandlerAdapter {

	@Override
	public void channelRead(ChannelHandlerContext ctx, Object msg)
			throws Exception {
		ByteBuf buf = (ByteBuf) msg;
		try {
			if (buf.readableBytes() < Protocol.FRAME_HEADER_LENGTH) {
				ctx.close();
				return;
			}
			int validate = buf.readInt();
			int length = buf.readInt();
			int expected = Server.AppConfig.getCrptorParam().getIvLen();
			if (validate != expected || length != validate
					|| buf.readableBytes() < length) {
				ctx.close();
				return;
			}
			byte[] iv = new byte[validate];
			buf.readBytes(iv);
			ctx.pipeline().replace(this, "dstHandler", new SDstHandler(iv));
		} finally {
			buf.release();
		}
	}

	@Override
	public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
		cause.printStackTrace();
		ctx.close();
	}
}
