package com.lightsocks.socks5.handler;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;

import java.util.logging.Logger;

import com.lightsocks.socks5.Client;
import com.lightsocks.socks5.crpt.CrptorParam;
import com.lightsocks.socks5.crpt.CrptorUtil;
import com.lightsocks.socks5.crpt.Icrptor;
import com.lightsocks.socks5.crpt.IcrptorImp;
import com.lightsocks.socks5.crpt.KeyUtil;
import com.lightsocks.socks5.util.Protocol;

/**
 * Server side connection of the client. Handles IV exchange, encryption of
 * outgoing data and decryption of incoming data.
 */
public class CRightHandler extends ChannelInboundHandlerAdapter implements
		ForwardAdapter {

	private static final Logger s_logger = Logger.getLogger(CRightHandler.class
			.getName());

	private Icrptor decrpt;
	private Icrptor encrptor;
	private ChannelHandlerContext ctx;
	private final ForwardAdapter forwardWriter;
	private boolean isInitEncrptor;
	private boolean isInitDecrptor;
	private boolean close;

	public CRightHandler(ForwardAdapter write) {
		this.forwardWriter = write;
	}

	@Override
	public void channelActive(ChannelHandlerContext ctx) throws Exception {
		this.ctx = ctx;
		forwardWriter.attach(this);
	}

	@Override
	public void channelRead(ChannelHandlerContext ctx, Object msg)
			throws Exception {
		ByteBuf buf = (ByteBuf) msg;
		try {
			if (!isInitDecrptor) {
				byte[] iv = parseIv(buf);
				if (iv == null) {
					closeNotify();
					return;
				}
				initDecryptor(iv);
				isInitDecrptor = true;
				forwardWriter.forwardReadyNotify();
				return;
			}
			if (buf.readableBytes() < Protocol.FRAME_HEADER_LENGTH) {
				closeNotify();
				return;
			}
			int validate = buf.readInt();
			int length = buf.readInt();
			if (!isValid(validate, length, buf.readableBytes())) {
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
			ByteBuf out = Unpooled.wrappedBuffer(plain, 0, validate);
			forwardWriter.forward(out);
		} catch (Exception e) {
			s_logger.warning("failed to process server data: " + e);
			closeNotify();
		} finally {
			buf.release();
		}
	}

	private byte[] parseIv(ByteBuf buf) {
		if (buf.readableBytes() < Protocol.FRAME_HEADER_LENGTH) {
			return null;
		}
		int validate = buf.readInt();
		int length = buf.readInt();
		int expected = Client.AppConfig.getCrptorParam().getIvLen();
		if (validate != expected || length != validate
				|| buf.readableBytes() < length) {
			return null;
		}
		byte[] iv = new byte[validate];
		buf.readBytes(iv);
		return iv;
	}

	private boolean isValid(int validate, int length, int readable) {
		return validate >= 0 && length >= validate && length <= readable
				&& length <= Protocol.MAX_CONTENT_LENGTH;
	}

	@Override
	public void channelInactive(ChannelHandlerContext ctx) throws Exception {
		close = true;
		if (forwardWriter != null) {
			forwardWriter.closeNotify();
		}
		super.channelInactive(ctx);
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
			if (close || ctx == null || !ctx.channel().isActive()) {
				return;
			}
			if (!isInitEncrptor) {
				initEncryptor();
				byte[] iv = encrptor.getIv();
				write(iv, iv.length);
				isInitEncrptor = true;
			}
			int total = m.readableBytes();
			int block = Client.AppConfig.getCrptorParam().getIvLen();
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
	public void attach(ForwardAdapter target) {
		// not used on this side
	}

	@Override
	public void forwardReadyNotify() {
		// not used on this side
	}

	@Override
	public void closeNotify() {
		if (!close) {
			close = true;
			if (ctx != null) {
				ctx.close();
			}
		}
	}

	private void initEncryptor() throws Exception {
		CrptorParam param = Client.AppConfig.getCrptorParam();
		byte[] iv = CrptorUtil.randomBytes(param.getIvLen());
		byte[] key = KeyUtil.evpBytesToKey(Client.AppConfig.getPassword(),
				param.getKeyLen());
		encrptor = new IcrptorImp(key, iv, param.getMode(), param.getType(), 0);
		encrptor.init();
	}

	private void initDecryptor(byte[] iv) throws Exception {
		CrptorParam param = Client.AppConfig.getCrptorParam();
		byte[] key = KeyUtil.evpBytesToKey(Client.AppConfig.getPassword(),
				param.getKeyLen());
		decrpt = new IcrptorImp(key, iv, param.getMode(), param.getType(), 1);
		decrpt.init();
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
		s_logger.warning("server connection error: " + cause);
		closeNotify();
	}
}
