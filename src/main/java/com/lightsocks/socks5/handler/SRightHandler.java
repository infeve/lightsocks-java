package com.lightsocks.socks5.handler;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;

import java.util.logging.Logger;

/**
 * Connection to the real target server on the server side.
 */
public class SRightHandler extends ChannelInboundHandlerAdapter implements
		ForwardAdapter {

	private static final Logger s_logger = Logger.getLogger(SRightHandler.class
			.getName());

	private ChannelHandlerContext ctx;
	private final ForwardAdapter forwardWriter;
	private boolean closed;

	public SRightHandler(ForwardAdapter write) {
		this.forwardWriter = write;
	}

	@Override
	public void channelActive(ChannelHandlerContext ctx) throws Exception {
		this.ctx = ctx;
		forwardWriter.attach(this);
		forwardWriter.forwardReadyNotify();
	}

	@Override
	public void channelInactive(ChannelHandlerContext ctx) throws Exception {
		closed = true;
		if (forwardWriter != null) {
			forwardWriter.closeNotify();
		}
		super.channelInactive(ctx);
	}

	@Override
	public void channelRead(ChannelHandlerContext ctx, Object msg)
			throws Exception {
		ByteBuf buf = (ByteBuf) msg;
		if (closed) {
			buf.release();
			return;
		}
		try {
			forwardWriter.forward(buf);
		} catch (Exception e) {
			s_logger.warning("failed to forward target data: " + e);
			closeNotify();
		}
	}

	@Override
	public void forward(ByteBuf buf) {
		if (!closed && ctx != null && ctx.channel().isActive()) {
			ctx.writeAndFlush(buf);
		} else {
			buf.release();
		}
	}

	@Override
	public void attach(ForwardAdapter target) {
		// not used on this side
	}

	@Override
	public void forwardReadyNotify() {
		// not used on this side
	}

	@Override
	public void closeNotify() {
		if (!closed) {
			closed = true;
			if (ctx != null) {
				ctx.close();
			}
		}
	}

	@Override
	public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
		s_logger.warning("target connection error: " + cause);
		closeNotify();
	}
}
