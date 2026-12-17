package com.lightsocks.socks5.crpt;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.nio.charset.StandardCharsets;

public final class KeyUtil {

	public static byte[] md5Sum(byte[] bytes) throws NoSuchAlgorithmException  {
			MessageDigest md5 = MessageDigest.getInstance("MD5");
			md5.update(bytes);
			return md5.digest();
	}

	public static byte[] evpBytesToKey(String password, int keyLen) throws NoSuchAlgorithmException {
		int md5Len = 16;
		int cnt = (keyLen - 1) / md5Len + 1;
		byte[] m = new byte[cnt * md5Len];
		byte[] passBytes = password.getBytes(StandardCharsets.UTF_8);
		byte[] sum = md5Sum(passBytes);
		System.arraycopy(sum, 0, m, 0, md5Len);
		byte[] d = new byte[md5Len + passBytes.length];
		int start = 0;
		for (int i = 1; i < cnt; i++) {
			start += md5Len;
			System.arraycopy(m, start - md5Len, d, 0, md5Len);
			System.arraycopy(passBytes, 0, d, md5Len, passBytes.length);
			byte[] sumd = md5Sum(d);
			System.arraycopy(sumd, 0, m, start, md5Len);
		}
		if (m.length == keyLen) {
			return m;
		}
		byte[] key = new byte[keyLen];
		System.arraycopy(m, 0, key, 0, keyLen);
		return key;
	}
}
