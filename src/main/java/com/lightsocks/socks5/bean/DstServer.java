package com.lightsocks.socks5.bean;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;

public class DstServer {
	private byte atyp;
	private byte[] addr;
	private byte[] port;

	public byte[] getAddr() {
		return addr;
	}

	public void setAddr(byte[] addr) {
		this.addr = addr;
	}

	public byte[] getPort() {
		return port;
	}

	public void setPort(byte[] port) {
		this.port = port;
	}

	public byte getAtyp() {
		return atyp;
	}

	public void setAtyp(byte atyp) {
		this.atyp = atyp;
	}

	public InetAddress getIP() throws UnknownHostException {
		if (atyp == 3) {
			return InetAddress.getByName(getHost());
		}
		return InetAddress.getByAddress(addr);
	}

	/**
	 * Returns a host string suitable for an asynchronous Netty connect. Domain
	 * names are returned as-is so DNS resolution is not performed on the event
	 * loop.
	 */
	public String getHost() throws UnknownHostException {
		if (atyp == 3) {
			return new String(addr, StandardCharsets.UTF_8);
		}
		return InetAddress.getByAddress(addr).getHostAddress();
	}

	public int getPt() {
		if (port == null || port.length < 2) {
			return 0;
		}
		return ((0x000000FF & port[0]) << 8) | (0x000000FF & port[1]);
	}

}
