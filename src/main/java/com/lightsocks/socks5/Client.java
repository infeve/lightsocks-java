package com.lightsocks.socks5;

import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;

import java.util.logging.Logger;

import com.lightsocks.socks5.bean.Config;
import com.lightsocks.socks5.crpt.CrptorParam;
import com.lightsocks.socks5.crpt.CrptorUtil;
import com.lightsocks.socks5.handler.CHandShakeHandler;
import com.lightsocks.socks5.util.ConfigUtil;

public class Client {

	private static final Logger s_logger = Logger.getLogger(Client.class
			.getName());
	private static EventLoopGroup bossGroup = new NioEventLoopGroup();
	private static EventLoopGroup workerGroup = new NioEventLoopGroup();
	public static Config AppConfig = null;

	public static void main(String[] args) throws Exception {
		ConfigUtil util = new ConfigUtil();
		util.parseConfig(args);
		if (isHelp(util)) {
			printUsage();
			return;
		}
		if (!checkParams(util)) {
			return;
		}
		new ClientListener(AppConfig.getLocalIp(), AppConfig.getLocalPort(),
				bossGroup, workerGroup).run();
	}

	private static boolean isHelp(ConfigUtil util) {
		return util.getValue("-h") != null || util.getValue("--h") != null
				|| util.getValue("-help") != null
				|| util.getValue("--help") != null;
	}

	private static void printUsage() {
		StringBuilder help = new StringBuilder();
		help.append("Usage of lightsocks-client: java -jar lightsocks-client.jar \r\n");
		help.append("-c=config.properties            specify config file \r\n");
		help.append("-s=192.168.1.102                server address \r\n");
		help.append("-p=8888                         server port \r\n");
		help.append("-k=Password!01                  password \r\n");
		help.append("-i=127.0.0.1                    local address \r\n");
		help.append("-l=1080                         local socks5 proxy port \r\n");
		help.append("-m=aes-cfb-128                  default aes-cfb-128 \r\n");
		help.append("if there is no args,application will search config.properties in classpath.");
		System.out.println(help.toString());
	}

	private static boolean checkParams(ConfigUtil util) {
		Config config = new Config();

		String serverIp = util.getValue("-s");
		if (isBlank(serverIp)) {
			s_logger.severe("must specify server address (-s)");
			return false;
		}
		config.setServerIp(serverIp.trim());

		Integer serverPort = parsePort(util.getValue("-p"), "server port");
		if (serverPort == null) {
			return false;
		}
		config.setServerPort(serverPort.intValue());

		Integer localPort = parsePort(util.getValue("-l"), "local port");
		if (localPort == null) {
			return false;
		}
		config.setLocalPort(localPort.intValue());

		String password = util.getValue("-k");
		if (password == null || password.length() == 0) {
			s_logger.severe("must specify password (-k)");
			return false;
		}
		config.setPassword(password);

		String localIp = util.getValue("-i");
		config.setLocalIp(isBlank(localIp) ? "127.0.0.1" : localIp.trim());

		String mode = util.getValue("-m");
		if (isBlank(mode)) {
			mode = "aes-cfb-128";
		}
		mode = mode.trim();
		CrptorParam param = CrptorUtil.getCrptorParam(mode);
		if (param == null) {
			s_logger.severe("unsupported method: " + mode
					+ " (supported: aes-cfb-128, blowfish)");
			return false;
		}
		config.setMode(mode);
		config.setCrptorParam(param);
		AppConfig = config;
		return true;
	}

	private static Integer parsePort(String value, String name) {
		if (isBlank(value)) {
			s_logger.severe("must specify " + name);
			return null;
		}
		try {
			int port = Integer.parseInt(value.trim());
			if (port < 1 || port > 65535) {
				s_logger.severe("invalid " + name + ": " + value);
				return null;
			}
			return Integer.valueOf(port);
		} catch (NumberFormatException ex) {
			s_logger.severe("invalid " + name + ": " + value);
			return null;
		}
	}

	private static boolean isBlank(String value) {
		return value == null || value.trim().length() == 0;
	}

	private final static class ClientListener {
		private static final Logger s_logger = Logger
				.getLogger(ClientListener.class.getName());

		private EventLoopGroup bossGroup;
		private EventLoopGroup workerGroup;
		private int port;
		private String addr;

		public ClientListener(String addr, int port, EventLoopGroup bossGroup,
				EventLoopGroup workerGroup) {
			this.addr = addr;
			this.port = port;
			this.bossGroup = bossGroup;
			this.workerGroup = workerGroup;
		}

		public void run() throws Exception {
			try {
				ServerBootstrap b = new ServerBootstrap();
				b.group(bossGroup, workerGroup)
						.channel(NioServerSocketChannel.class)
						.option(ChannelOption.SO_BACKLOG, 128)
						.option(ChannelOption.SO_REUSEADDR, true)
						.childOption(ChannelOption.SO_KEEPALIVE, true)
						.childOption(ChannelOption.TCP_NODELAY, true)
						.childHandler(new ChannelInitializer<SocketChannel>() {
							@Override
							protected void initChannel(SocketChannel ch)
									throws Exception {
								ch.pipeline().addLast(
										new CHandShakeHandler());
							}
						});

				ChannelFuture f = b.bind(addr, port).sync();
				s_logger.info("start.../" + addr + ":" + port);
				f.channel().closeFuture().sync();
				s_logger.info("stop.../" + addr + ":" + port);
			} finally {
				workerGroup.shutdownGracefully();
				bossGroup.shutdownGracefully();
			}
		}
	}

	public static EventLoopGroup getBossGroup() {
		return bossGroup;
	}

	public static EventLoopGroup getWorkerGroup() {
		return workerGroup;
	}

}
