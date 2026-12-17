package com.lightsocks.socks5.handler;

import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;

import java.util.logging.Logger;

import com.lightsocks.socks5.Server;
import com.lightsocks.socks5.bean.DstServer;
import com.lightsocks.socks5.crpt.CrptorParam;
import com.lightsocks.socks5.crpt.CrptorUtil;
import com.lightsocks.socks5.crpt.Icrptor;
import com.lightsocks.socks5.crpt.IcrptorImp;
import com.lightsocks.socks5.crpt.KeyUtil;
import com.lightsocks.socks5.util.Protocol;

/**
 * Server side of a client connection. Connects to the target asynchronously,
 * buffers early client data until the target is ready and encrypts responses.
 */
public class SLeftHandler extends ChannelInboundHandlerAdapter implements
		ForwardAdapter {

	private static final Logger s_logger = Logger.getLogger(SLeftHandler.class
			.getName());

	private final Icrptor decrpt;
	private Icrptor encrptor;
	private final DstServer dst;
	private ChannelHandlerContext ctx;
	private ForwardAdapter forwardWriter;
	private ByteBuf pending;
	private boolean isInitEncrptor;
	private boolean ready;
	private boolean closed;

	public SLeftHandler(Icrptor decrpt, DstServer dst) {
		this.decrpt = decrpt;
		this.dst = dst;
	}

	@Override
	public void handlerAdded(final ChannelHandlerContext ctx) {
		this.ctx = ctx;
		try {
			final String host = dst.getHost();
			final int port = dst.getPt();
			Bootstrap b = new Bootstrap();
			b.group(ctx.channel().eventLoop()).channel(NioSocketChannel.class)
					.option(ChannelOption.TCP_NODELAY, true)
					.option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 10000)
					.handler(new ChannelInitializer<SocketChannel>() {
						@Override
						protected void initChannel(SocketChannel ch)
								throws Exception {
							ch.pipeline().addLast(
									new SRightHandler(SLeftHandler.this));
						}
					});
			b.connect(host, port).addListener(new ChannelFutureListener() {
				@Override
				public void operationComplete(ChannelFuture future)
						throws Exception {
					if (!future.isSuccess()) {
						s_logger.warning("connect to target " + host + ":"
								+ port + " failed: " + future.cause());
						closeNotify();
					}
				}
			});
		} catch (Exception e) {
			s_logger.warning("failed to init target connection: " + e);
			closeNotify();
		}
	}

	@Override
	public void channelRead(ChannelHandlerContext ctx, Object msg)
			throws Exception {
		ByteBuf buf = (ByteBuf) msg;
		try {
			if (closed) {
				return;
			}
			if (buf.readableBytes() < Protocol.FRAME_HEADER_LENGTH) {
				closeNotify();
				return;
			}
			int validate = buf.readInt();
			int length = buf.readInt();
			if (validate < 0 || length < validate
					|| length > buf.readableBytes()
					|| length > Protocol.MAX_CONTENT_LENGTH) {
				closeNotify();
				return;
			}
			byte[] content = new byte[length];
			buf.readBytes(content);
			byte[] plain = decrpt.update(content);
			if (plain == null || plain.length < validate) {
				closeNotify();
				return;
			}
			if (validate == 0) {
				return;
			}
			if (!ready || forwardWriter == null) {
				if (pending == null) {
					pending = ctx.alloc().buffer();
				}
				if (pending.readableBytes() + validate > Protocol.MAX_PENDING_BYTES) {
					closeNotify();
					return;
				}
				pending.writeBytes(plain, 0, validate);
			} else {
				ByteBuf out = Unpooled.wrappedBuffer(plain, 0, validate);
				forwardWriter.forward(out);
			}
		} catch (Exception e) {
			s_logger.warning("failed to process client data: " + e);
			closeNotify();
		} finally {
			buf.release();
		}
	}

	@Override
	public void forward(ByteBuf m) throws Exception {
		if (m == null) {
			return;
		}
		try {
			if (m.readableBytes() == 0) {
				return;
			}
			if (closed || ctx == null || !ctx.channel().isActive()) {
				return;
			}
			if (!isInitEncrptor) {
				initEncryptor();
				byte[] iv = encrptor.getIv();
				write(iv, iv.length);
				isInitEncrptor = true;
			}
			int total = m.readableBytes();
			int block = Server.AppConfig.getCrptorParam().getIvLen();
			int padded = ((total + block - 1) / block) * block;
			byte[] plain = new byte[padded];
			m.readBytes(plain, 0, total);
			byte[] cipher = encrptor.update(plain);
			if (cipher == null || cipher.length < total) {
				closeNotify();
				return;
			}
			write(cipher, total);
		} catch (Exception e) {
			s_logger.warning("failed to encrypt/forward: " + e);
			closeNotify();
		} finally {
			m.release();
		}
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
	public void closeNotify() {
		if (closed) {
			return;
		}
		closed = true;
		releasePending();
		if (ctx != null) {
			ctx.close();
		}
	}

	@Override
	public void attach(ForwardAdapter target) {
		this.forwardWriter = target;
	}

	@Override
	public void forwardReadyNotify() {
		if (closed || ready) {
			return;
		}
		if (!isInitEncrptor) {
			try {
				initEncryptor();
				byte[] iv = encrptor.getIv();
				write(iv, iv.length);
				isInitEncrptor = true;
			} catch (Exception e) {
				s_logger.warning("failed to init server encryptor: " + e);
				closeNotify();
				return;
			}
		}
		ready = true;
		if (pending != null) {
			ByteBuf data = pending;
			pending = null;
			if (data.isReadable() && forwardWriter != null) {
				try {
					forwardWriter.forward(data);
				} catch (Exception e) {
					data.release();
					s_logger.warning("failed to flush pending data: " + e);
					closeNotify();
				}
			} else {
				data.release();
			}
		}
	}

	private void initEncryptor() throws Exception {
		CrptorParam param = Server.AppConfig.getCrptorParam();
		byte[] iv = CrptorUtil.randomBytes(param.getIvLen());
		byte[] key = KeyUtil.evpBytesToKey(Server.AppConfig.getPassword(),
				param.getKeyLen());
		encrptor = new IcrptorImp(key, iv, param.getMode(), param.getType(), 0);
		encrptor.init();
	}

	private void write(byte[] data, int validate) {
		ByteBuf buf = ctx.alloc().buffer(
				Protocol.FRAME_HEADER_LENGTH + data.length);
		buf.writeInt(validate);
		buf.writeInt(data.length);
		buf.writeBytes(data);
		ctx.writeAndFlush(buf);
	}

	@Override
	public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
		s_logger.warning("target connection error: " + cause);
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
