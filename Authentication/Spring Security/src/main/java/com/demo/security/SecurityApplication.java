package com.demo.security;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * ================================================================
 * Spring Security 认证教学项目 — 启动类
 * ================================================================
 *
 * 【与 Session 版 AuthenticationApplication.java 的区别】
 *
 * Session 版：
 *   - 只有 @SpringBootApplication（Spring Web + JPA + Thymeleaf）
 *   - 手动注册 AuthenticationInterceptor
 *   - 手动编写 AuthController.login() 处理登录
 *   - 手动操作 HttpSession 管理用户状态
 *
 * Security 版：
 *   - @SpringBootApplication + spring-boot-starter-security 自动配置
 *   - 不需要手动注册拦截器（SecurityFilterChain 替代）
 *   - 不需要手动编写登录处理（UsernamePasswordAuthenticationFilter 替代）
 *   - 不需要手动操作 Session（SecurityContextPersistenceFilter 替代）
 *
 * 【@SpringBootApplication 做了什么？】
 * 当 classpath 中有 spring-boot-starter-security 时，
 * Spring Boot 自动配置会发现并加载：
 *   1. SecurityAutoConfiguration → 创建默认的 SecurityFilterChain
 *   2. UserDetailsServiceAutoConfiguration → 创建默认的 UserDetailsService
 *   3. 生成随机密码并打印到控制台（我们自定义后会覆盖）
 *
 * 【Spring Security 自动配置的覆盖】
 * 当我们在 SecurityConfig 中自定义了 SecurityFilterChain Bean 后，
 * Spring Boot 的默认 SecurityFilterChain 会被自动替换。
 * 这就是 Spring Boot "习惯优于配置" 的体现：
 *   默认提供合理的配置 → 但允许开发者完全覆盖。
 *
 * ================================================================
 */
@SpringBootApplication
public class SecurityApplication {

    public static void main(String[] args) {

        SpringApplication.run(SecurityApplication.class, args);

        /*
         * 启动成功后，控制台会显示：
         *
         * 1. DataInitializer 创建的演示账户信息
         * 2. SecurityFilterChain 构建日志
         * 3. Tomcat 监听的端口号 (8082)
         * 4. Spring Security DEBUG 日志（可在控制台看到过滤器链）
         */
        System.out.println("\n");
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║       Spring Security 认证教学项目 启动成功！                ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║  访问地址：http://localhost:8082                            ║");
        System.out.println("║  登录页：  http://localhost:8082/login                      ║");
        System.out.println("║  注册页：  http://localhost:8082/register                   ║");
        System.out.println("║  H2 控制台：http://localhost:8082/h2-console               ║");
        System.out.println("║                                                            ║");
        System.out.println("║  演示账户：                                                  ║");
        System.out.println("║    管理员: demo  / password123  (ROLE_ADMIN)               ║");
        System.out.println("║    普通用户: user / password123  (ROLE_USER)               ║");
        System.out.println("║                                                            ║");
        System.out.println("║  【教学实验】                                                ║");
        System.out.println("║  1. 用 user 登录 → 访问 /admin → 观察 403 访问被拒绝      ║");
        System.out.println("║  2. 用 demo 登录 → 访问 /admin → 正常进入管理后台          ║");
        System.out.println("║  3. 查看控制台 DEBUG 日志 → 观察过滤器链执行顺序           ║");
        System.out.println("║  4. 对比 Session 版 (8081 端口) 的差异                    ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        System.out.println();
    }
}
