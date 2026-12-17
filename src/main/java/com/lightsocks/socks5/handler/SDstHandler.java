package com.lightsocks.socks5.handler;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;

import com.lightsocks.socks5.Server;
import com.lightsocks.socks5.bean.DstServer;
import com.lightsocks.socks5.crpt.CrptorParam;
import com.lightsocks.socks5.crpt.Icrptor;
import com.lightsocks.socks5.crpt.IcrptorImp;
import com.lightsocks.socks5.crpt.KeyUtil;
import com.lightsocks.socks5.util.Protocol;

/**
 * Decrypts the first data frame containing the destination address and installs
 * the forwarding handler.
 */
public class SDstHandler extends ChannelInboundHandlerAdapter {

	private final byte[] iv;
	private Icrptor decrpt;

	public SDstHandler(byte[] iv) {
		this.iv = iv;
	}

	@Override
	public void handlerAdded(ChannelHandlerContext ctx) {
		try {
			initDecryptor(iv);
		} catch (Exception e) {
			e.printStackTrace();
			ctx.close();
		}
	}

	@Override
	public void channelRead(ChannelHandlerContext ctx, Object msg)
			throws Exception {
		ByteBuf buf = (ByteBuf) msg;
		try {
			DstServer server = getDstServer(buf);
			if (server == null) {
				ctx.close();
				return;
			}
			ctx.pipeline().replace(this, "leftHandler",
					new SLeftHandler(decrpt, server));
		} finally {
			buf.release();
		}
	}

	private DstServer getDstServer(ByteBuf buf) {
		if (buf.readableBytes() < Protocol.FRAME_HEADER_LENGTH) {
			return null;
		}
		int validate = buf.readInt();
		int length = buf.readInt();
		if (validate < 1 || length < validate
				|| length > buf.readableBytes()
				|| length > Protocol.MAX_CONTENT_LENGTH) {
			return null;
		}
		byte[] content = new byte[length];
		buf.readBytes(content);
		byte[] res = decrpt.update(content);
		if (res == null || res.length < validate) {
			return null;
		}

		byte atyp = res[0];
		int addrLen;
		int off;
		if (atyp == 1) {
			addrLen = 4;
			off = 1;
		} else if (atyp == 4) {
			addrLen = 16;
			off = 1;
		} else if (atyp == 3) {
			if (validate < 2) {
				return null;
			}
			addrLen = res[1] & 0xFF;
			if (addrLen == 0) {
				return null;
			}
			off = 2;
		} else {
			return null;
		}
		int portOff = off + addrLen;
		if (validate < portOff + 2) {
			return null;
		}
		DstServer server = new DstServer();
		server.setAtyp(atyp);
		byte[] addr = new byte[addrLen];
		System.arraycopy(res, off, addr, 0, addrLen);
		server.setAddr(addr);
		byte[] port = new byte[2];
		port[0] = res[portOff];
		port[1] = res[portOff + 1];
		server.setPort(port);
		return server;
	}

	private void initDecryptor(byte[] iv) throws Exception {
		CrptorParam param = Server.AppConfig.getCrptorParam();
		byte[] key = KeyUtil.evpBytesToKey(Server.AppConfig.getPassword(),
				param.getKeyLen());
		decrpt = new IcrptorImp(key, iv, param.getMode(), param.getType(), 1);
		decrpt.init();
	}

	@Override
	public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
		cause.printStackTrace();
		ctx.close();
	}
}
