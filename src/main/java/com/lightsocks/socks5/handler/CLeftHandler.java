package com.lightsocks.socks5.handler;

import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.LengthFieldBasedFrameDecoder;

import java.util.logging.Logger;

import com.lightsocks.socks5.Client;
import com.lightsocks.socks5.bean.DstServer;
import com.lightsocks.socks5.util.Protocol;

/**
 * Local side of a client connection. Buffers early local data, connects to the
 * server asynchronously and forwards the destination address first.
 */
public class CLeftHandler extends ChannelInboundHandlerAdapter implements
		ForwardAdapter {

	private static final Logger s_logger = Logger.getLogger(CLeftHandler.class
			.getName());

	private ChannelHandlerContext ctx;
	private ForwardAdapter forwardWriter;
	private final DstServer dst;
	private ByteBuf pending;
	private boolean closed;
	private boolean replied;

	public CLeftHandler(DstServer dst) {
		this.dst = dst;
	}

	@Override
	public void handlerAdded(final ChannelHandlerContext ctx) {
		this.ctx = ctx;
		try {
			Bootstrap b = new Bootstrap();
			b.group(ctx.channel().eventLoop()).channel(NioSocketChannel.class)
					.option(ChannelOption.TCP_NODELAY, true)
					.option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 10000)
					.handler(new ChannelInitializer<SocketChannel>() {
						@Override
						protected void initChannel(SocketChannel ch)
								throws Exception {
							ch.pipeline()
									.addLast(
											new LengthFieldBasedFrameDecoder(
													Protocol.MAX_FRAME_LENGTH,
													4, 4),
											new CRightHandler(CLeftHandler.this));
						}
					});
			b.connect(Client.AppConfig.getServerIp(),
					Client.AppConfig.getServerPort()).addListener(
					new ChannelFutureListener() {
						@Override
						public void operationComplete(ChannelFuture future)
								throws Exception {
							if (!future.isSuccess()) {
								s_logger.warning("connect to server failed: "
										+ future.cause());
								closeNotify();
							}
						}
					});
		} catch (Exception e) {
			s_logger.warning("failed to init server connection: " + e);
			closeNotify();
		}
	}

	@Override
	public void channelRead(ChannelHandlerContext ctx, Object msg)
			throws Exception {
		ByteBuf buf = (ByteBuf) msg;
		if (closed) {
			buf.release();
			return;
		}
		if (forwardWriter == null) {
			if (pending == null) {
				pending = ctx.alloc().buffer();
			}
			if (pending.readableBytes() + buf.readableBytes() > Protocol.MAX_PENDING_BYTES) {
				buf.release();
				closeNotify();
				return;
			}
			pending.writeBytes(buf);
			buf.release();
			return;
		}
		forwardWriter.forward(buf);
	}

	private void sendDstAddress() throws Exception {
		int addLen = dst.getAddr().length;
		boolean domain = dst.getAtyp() == 3;
		int headLength = 1 + (domain ? 1 : 0) + addLen + 2;
		ByteBuf buf = ctx.alloc().buffer(headLength);
		buf.writeByte(dst.getAtyp());
		if (domain) {
			buf.writeByte(addLen);
		}
		buf.writeBytes(dst.getAddr());
		buf.writeBytes(dst.getPort());
		forwardWriter.forward(buf);
	}

	@Override
	public void channelInactive(ChannelHandlerContext ctx) throws Exception {
		if (forwardWriter != null) {
			forwardWriter.closeNotify();
		}
		closed = true;
		releasePending();
		super.channelInactive(ctx);
	}

	@Override
	public void forward(ByteBuf buf) throws Exception {
		if (closed || ctx == null || !ctx.channel().isActive()) {
			buf.release();
			return;
		}
		ctx.writeAndFlush(buf);
	}

	@Override
	public void attach(ForwardAdapter target) {
		if (closed) {
			return;
		}
		this.forwardWriter = target;
		try {
			sendDstAddress();
			if (pending != null) {
				ByteBuf data = pending;
				pending = null;
				if (data.isReadable()) {
					forwardWriter.forward(data);
				} else {
					data.release();
				}
			}
		} catch (Exception e) {
			s_logger.warning("failed to send destination: " + e);
			closeNotify();
		}
	}

	@Override
	public void forwardReadyNotify() {
		if (closed || replied) {
			return;
		}
		replied = true;
		if (ctx != null && ctx.channel().isActive()) {
			Protocol.writeSocks5Reply(ctx, 0x00);
		} else if (ctx != null) {
			ctx.close();
		}
	}

	@Override
	public void closeNotify() {
		if (closed) {
			return;
		}
		closed = true;
		releasePending();
		if (ctx == null) {
			return;
		}
		if (!replied && ctx.channel().isActive()) {
			replied = true;
			Protocol.writeSocks5Reply(ctx, 0x01).addListener(
					ChannelFutureListener.CLOSE);
		} else {
			ctx.close();
		}
	}

	@Override
	public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
		s_logger.warning("client connection error: " + cause);
		if (forwardWriter != null) {
			forwardWriter.closeNotify();
		}
		closeNotify();
	}

	private void releasePending() {
		if (pending != null) {
			pending.release();
			pending = null;
		}
	}
}
