package com.demo.security.config;

import com.demo.security.service.CustomUserDetailsService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;

/**
 * ================================================================
 * ★★★ Spring Security 核心配置类 ★★★
 * ================================================================
 *
 * 这个类是 Spring Security 项目的"大脑"，定义了：
 * 1. SecurityFilterChain — 安全过滤器链（替代 Session 版的 HandlerInterceptor）
 * 2. AuthenticationManager — 认证管理器（替代 Session 版的 UserService.login()）
 * 3. BCryptPasswordEncoder — 密码编码器（替代 Session 版的 PasswordEncoderConfig）
 *
 * ================================================================
 *
 * 【Spring Security 过滤器链架构（按执行顺序）】
 *
 * 当一个 HTTP 请求到达时，它按顺序经过以下 Filter：
 *
 * ┌─────────────────────────────────────────────────────────────────┐
 * │  HTTP 请求 → Tomcat → DelegatingFilterProxy                    │
 * │    → FilterChainProxy (Spring Security 的 FILTER_CHAIN)        │
 * │                                                                │
 * │  ① SecurityContextPersistenceFilter                            │
 * │     【请求开始】从 HttpSession 中取出 SecurityContext，          │
 * │     放入 SecurityContextHolder (ThreadLocal)                    │
 * │     → 对应 Session 版：request.getSession(false)                │
 * │                                                                │
 * │  ② CsrfFilter                                                 │
 * │     【跨站请求伪造防护】校验 POST/PUT/DELETE 请求的 CSRF Token   │
 * │     → 对应 Session 版：无（Session 版没有 CSRF 防护）            │
 * │                                                                │
 * │  ③ UsernamePasswordAuthenticationFilter                        │
 * │     【登录认证】只在 POST /login 时触发！                        │
 * │     提取 username+password → 创建 AuthenticationToken           │
 * │     → 调用 AuthenticationManager.authenticate()                 │
 * │     → 对应 Session 版：AuthController.login() 方法              │
 * │                                                                │
 * │  ④ LogoutFilter                                                │
 * │     【注销】只在 /logout 时触发                                 │
 * │     清除 SecurityContext + 销毁 Session + 清除 Cookie           │
 * │     → 对应 Session 版：AuthController.logout()                  │
 * │                                                                │
 * │  ⑤ AuthorizationFilter                                        │
 * │     【授权检查】检查当前请求是否需要认证、当前用户是否有权限     │
 * │     → 对应 Session 版：AuthenticationInterceptor.preHandle()   │
 * │                                                                │
 * │  ⑥ ExceptionTranslationFilter                                 │
 * │     【异常转换】将安全异常转换为 HTTP 响应                       │
 * │     未登录 → AuthenticationEntryPoint → 302 /login              │
 * │     权限不足 → AccessDeniedHandler → 302 /access-denied         │
 * │                                                                │
 * │  ... 其他 Filter（HeaderWriterFilter, SessionManagementFilter 等）│
 * │                                                                │
 * │  → DispatcherServlet → @Controller                            │
 * │                                                                │
 * │  【请求结束】SecurityContextPersistenceFilter                    │
 * │     将 SecurityContext 持久化回 HttpSession                     │
 * │     清除 ThreadLocal（防止内存泄漏）                             │
 * │     → 对应 Session 版：无（Session 版没有清理机制）              │
 * └─────────────────────────────────────────────────────────────────┘
 *
 * 【理解关键：Spring Security 并没有发明新的"用户状态存储机制"】
 * 它仍然使用 HttpSession + Cookie (JSESSIONID) 来维持会话状态。
 * 它只是在 HttpSession 之上封装了 SecurityContext 和 SecurityContextHolder。
 *
 * HttpSession 是由内嵌的 Tomcat 管理的（与 Spring Security 无关）。
 * SecurityContextPersistenceFilter 的作用是：
 *   - 请求开始：HttpSession → 读取 SecurityContext → 放入 ThreadLocal
 *   - 请求结束：ThreadLocal → 取出 SecurityContext → 写回 HttpSession
 *
 * ================================================================
 */
@Configuration
@EnableWebSecurity
// ★ @EnableWebSecurity 的作用：
// 1. 导入 WebSecurityConfiguration — 创建 FilterChainProxy
// 2. 导入 HttpSecurityConfiguration — 创建 HttpSecurity Builder
// 3. 导入 AuthenticationConfiguration — 创建全局 AuthenticationManager
// 4. 启用 @PreAuthorize、@Secured 等方法级安全注解支持
// 5. 标记这个类为 Spring Security 的 Java 配置入口
public class SecurityConfig {

    /**
     * ★ 自定义的 UserDetailsService — 告诉 Spring Security "去哪里找用户"
     *
     * 当用户登录时，DaoAuthenticationProvider 会调用
     * customUserDetailsService.loadUserByUsername(username)
     * 来从数据库加载用户信息。
     *
     * Session 版对照：没有 UserDetailsService 的概念，
     * 而是直接在 UserService.login() 中调用 userRepository.findByUsername()
     */
    @Autowired
    private CustomUserDetailsService customUserDetailsService;

    // ================================================================
    // 1. BCryptPasswordEncoder Bean
    // ================================================================
    // 对应 Session 版：PasswordEncoderConfig.java 中的 BCryptPasswordEncoder Bean
    // 区别：Session 版单独一个配置类，Security 版合并到这里
    //
    // ★ BCryptPasswordEncoder 在项目中两个地方被使用：
    //   ① UserService.register() → passwordEncoder.encode(rawPassword)
    //      （注册时加密密码存入数据库）
    //   ② DaoAuthenticationProvider.additionalAuthenticationChecks() → passwordEncoder.matches(raw, encoded)
    //      （登录时验证密码，由 Spring Security 自动调用，开发者不需要手动写）
    // ================================================================

    /**
     * BCryptPasswordEncoder — BCrypt 哈希算法的 Spring Security 封装
     *
     * BCrypt 算法特点：
     * - 自动生成随机盐（salt），每次加密结果不同，即使相同明文
     * - 成本因子 10（2^10 = 1024 轮哈希），可调节安全性
     * - 输出格式：$2a$10$[22字符盐][31字符哈希]
     * - matches() 方法是恒定时间比较（防时序攻击）
     *
     * 对应 Session 版：PasswordEncoderConfig.java 中完全相同的 Bean
     */
    @Bean
    public BCryptPasswordEncoder passwordEncoder() {
        System.out.println("\n===== [SecurityConfig] BCryptPasswordEncoder Bean 初始化 =====");
        System.out.println("BCrypt 成本因子: 10 (2^10 = 1024 轮哈希)");
        System.out.println("此 Bean 用于: 注册时 encode() + 登录时 matches()");
        System.out.println("===========================================================\n");
        return new BCryptPasswordEncoder();
    }

    // ================================================================
    // 2. ★★★ SecurityFilterChain — 安全过滤器链（Spring Security 核心） ★★★
    // ================================================================
    //
    // 这个 Bean 替代了 Session 版的三段代码：
    //   - WebMvcConfig.java（拦截器注册 + 白名单配置）
    //   - AuthenticationInterceptor.java（认证检查逻辑）
    //   - AuthController.java 中的 POST /login 方法（登录处理逻辑）
    //
    // 一个 SecurityFilterChain 统一了以上所有功能！
    //
    // ★★★ 请求到达时的处理流程 ★★★
    //
    // 场景一：未登录用户访问 /home
    //   ① AuthorizationFilter 检查：.anyRequest().authenticated()
    //   ② 发现 Authentication == null（SecurityContextHolder 中没有认证信息）
    //   ③ 抛出 AccessDeniedException
    //   ④ ExceptionTranslationFilter 捕获异常
    //   ⑤ AuthenticationEntryPoint（LoginUrlAuthenticationEntryPoint）
    //   ⑥ 302 重定向到 /login
    //   → 对应 Session 版：AuthenticationInterceptor.preHandle() 的 302 重定向
    //
    // 场景二：用户访问 /login（GET 请求）
    //   ① GET /login 匹配 .requestMatchers("/login").permitAll()
    //   ② 跳过认证检查，直接放行到 AuthController.loginPage()
    //   ③ AuthController 返回 login.html 页面
    //   → 对应 Session 版：WebMvcConfig 的 excludePathPatterns("/login")
    //
    // 场景三：用户提交登录表单（POST /login）
    //   ① UsernamePasswordAuthenticationFilter 拦截 POST /login
    //   ② 从 request 提取 username + password
    //   ③ 构造 UsernamePasswordAuthenticationToken（未认证）
    //   ④ 调用 AuthenticationManager.authenticate()
    //   ⑤ 认证成功 → 存入 SecurityContextHolder
    //   ⑥ SavedRequestAwareAuthenticationSuccessHandler → 302 /home
    //   → 对应 Session 版：AuthController.login() 的 POST 方法
    //
    // 场景四：ROLE_USER 用户访问 /admin
    //   ① AuthorizationFilter 检查：.requestMatchers("/admin/**").hasRole("ADMIN")
    //   ② 遍历 Authentication.getAuthorities()
    //   ③ 没有找到 "ROLE_ADMIN"
    //   ④ 抛出 AccessDeniedException
    //   ⑤ ExceptionTranslationFilter 捕获
    //   ⑥ AccessDeniedHandler → 302 /access-denied
    //   → 对应 Session 版：无（Session 版无法区分"未登录"和"权限不足"）
    //
    // 场景五：点击退出
    //   ① LogoutFilter 拦截 /logout
    //   ② SecurityContextLogoutHandler：
    //      - 清除 SecurityContextHolder
    //      - 销毁 HttpSession（session.invalidate()）
    //      - 清除 JSESSIONID Cookie
    //   ③ SimpleUrlLogoutSuccessHandler → 302 /login?logout
    //   → 对应 Session 版：AuthController.logout() 方法

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        System.out.println("\n===== [SecurityConfig] SecurityFilterChain 开始构建 =====");
        System.out.println("将按顺序配置：");
        System.out.println("  1. CSRF 保护");
        System.out.println("  2. 授权规则 (AuthorizationFilter)");
        System.out.println("  3. 表单登录 (UsernamePasswordAuthenticationFilter)");
        System.out.println("  4. 注销 (LogoutFilter)");
        System.out.println("  5. 异常处理 (ExceptionTranslationFilter)");
        System.out.println("  6. H2 控制台兼容（禁用 X-Frame-Options）");
        System.out.println("===========================================================\n");

        // ----------------------------------------------------------------
        // 2a. ★ 授权规则 — 对应 Session 版的 WebMvcConfig + AuthenticationInterceptor
        // ----------------------------------------------------------------
        // authorizeHttpRequests() 内部创建了 AuthorizationFilter
        // 使用 Lambda DSL（Spring Security 6 推荐方式，不是废弃的链式 API）
        http.authorizeHttpRequests(auth -> auth
                // ★ permitAll() — 不需要认证，直接放行
                //   对应 Session 版 WebMvcConfig 中的 excludePathPatterns()
                //   这些 URL 无论是否登录都可以访问
                .requestMatchers(
                        "/login",       // 登录页面（GET）
                        "/register",    // 注册页面 + 注册处理（GET + POST）
                        "/css/**",      // 样式文件
                        "/js/**",       // JavaScript 文件
                        "/images/**"    // 图片资源
                ).permitAll()

                // ★ hasRole("ADMIN") — 需要 ROLE_ADMIN 角色
                //   对应 Session 版：无（Session 版没有角色区分）
                //
                //   Spring Security 内部处理：
                //   ① 取 Authentication.getAuthorities()
                //   ② 遍历是否有 SimpleGrantedAuthority("ROLE_ADMIN")
                //   ③ hasRole("ADMIN") 会自动添加 ROLE_ 前缀 → 查找 "ROLE_ADMIN"
                //   ④ 如果没找到 → AccessDeniedException → 302 /access-denied
                .requestMatchers("/admin/**").hasRole("ADMIN")

                // ★ hasAnyRole("USER", "ADMIN") — 需要 ROLE_USER 或 ROLE_ADMIN 角色
                //   ROLE_ADMIN 也能访问用户页面（管理员也有用户的基本权限）
                //   使用 hasAnyRole 比 hasRole 更灵活，允许多个角色中的一个
                .requestMatchers("/user/**").hasAnyRole("USER", "ADMIN")

                // ★ authenticated() — 需要已登录（任何角色都可以）
                //   对应 Session 版：AuthenticationInterceptor 中检查 session != null
                //
                //   区别：Security 版的 authenticated() 只要求已认证，
                //   不检查具体角色。Session 版更简单——只要 session 中有用户就算"已登录"。
                .anyRequest().authenticated()
        );

        System.out.println("  ✅ [授权规则] 已配置");
        System.out.println("     /login、/register、/css/**、/js/** → permitAll()");
        System.out.println("     /admin/**                          → hasRole('ADMIN')");
        System.out.println("     /user/**                           → hasAnyRole('USER', 'ADMIN')");
        System.out.println("     其他所有请求                         → authenticated()");

        // ----------------------------------------------------------------
        // 2b. ★ 表单登录配置 — 创建 UsernamePasswordAuthenticationFilter
        // ----------------------------------------------------------------
        // formLogin() 内部做了以下事情：
        // ① 创建一个 UsernamePasswordAuthenticationFilter
        // ② 设置它的拦截 URL = /login (POST)
        // ③ 将它插入到 SecurityFilterChain 的指定位置
        // ④ 配置 AuthenticationSuccessHandler（登录成功后的跳转）
        // ⑤ 配置 AuthenticationFailureHandler（登录失败后的跳转）
        //
        // ★★★ UsernamePasswordAuthenticationFilter 的工作流程 ★★★
        //
        // 当用户 POST /login 时（携带 username 和 password 参数）：
        //
        // Step 1: attemptAuthentication(request, response)
        //   → 从 request.getParameter("username") 获取用户名
        //   → 从 request.getParameter("password") 获取密码
        //   → 构造 UsernamePasswordAuthenticationToken(username, password)
        //     → 此时 token.isAuthenticated() == false
        //
        // Step 2: AuthenticationManager.authenticate(token)
        //   → ProviderManager 遍历 AuthenticationProvider 列表
        //   → 找到 DaoAuthenticationProvider
        //
        // Step 3: DaoAuthenticationProvider.retrieveUser(username, token)
        //   → 调用 CustomUserDetailsService.loadUserByUsername(username)
        //   → 从数据库加载用户 → 得到 UserDetails 对象
        //
        // Step 4: DaoAuthenticationProvider.additionalAuthenticationChecks(userDetails, token)
        //   → 从 token 取用户输入的密码（rawPassword）
        //   → 从 userDetails 取数据库中的密码（BCrypt 哈希）
        //   → ★★★ 调用 passwordEncoder.matches(rawPassword, encodedPassword) ★★★
        //   → 这就是 "BCrypt.matches() 在哪里调用？" 的答案！
        //
        // Step 5: 如果 matches() 返回 true
        //   → createSuccessAuthentication(userDetails, token)
        //   → 创建新的 UsernamePasswordAuthenticationToken(principal, credentials, authorities)
        //     → 此时 token.isAuthenticated() == true
        //   → SecurityContextHolder.getContext().setAuthentication(newToken)
        //   → 认证信息存入 ThreadLocal
        //
        // Step 6: AuthenticationSuccessHandler
        //   → SavedRequestAwareAuthenticationSuccessHandler
        //   → 如果之前访问了受保护页面 → 重定向回去
        //   → 否则 → 重定向到 defaultSuccessUrl("/home")
        //
        // 【响应回去时发生了什么？】
        // SecurityContextPersistenceFilter 在请求结束时：
        //   ① 从 SecurityContextHolder 取出 SecurityContext
        //   ② 存入 HttpSession: session.setAttribute("SPRING_SECURITY_CONTEXT", securityContext)
        //   ③ Tomcat 自动添加响应头: Set-Cookie: JSESSIONID=xxx
        //   ④ 浏览器保存 Cookie，下次请求自动携带
        //
        // ★ 对应 Session 版的 AuthController.login() 完整流程 ★

        http.formLogin(form -> form
                // loginPage("/login") — ★ 自定义登录页面的 URL（GET 请求）
                // 当用户未登录访问受保护页面时，Spring Security 会重定向到这里
                // 我们需要自己写一个 @GetMapping("/login") 返回 login.html
                // 如果不设置，Spring Security 会使用自带的默认登录页面
                .loginPage("/login")

                // loginProcessingUrl("/login") — ★ 登录表单提交的 URL（POST 请求）
                // UsernamePasswordAuthenticationFilter 会拦截这个 URL 的 POST 请求
                // 所以我们不需要写 @PostMapping("/login") Controller 方法！
                // 这是与 Session 版最大的区别之一
                .loginProcessingUrl("/login")

                // defaultSuccessUrl("/home") — 登录成功后的默认跳转
                //   - 如果用户直接访问 /login 后登录 → 跳转到 /home
                //   - 如果用户访问 /admin 被拦截后登录 → 跳转回 /admin
                //     这是 SavedRequestAwareAuthenticationSuccessHandler 的行为
                .defaultSuccessUrl("/home", true)  // true = 始终跳转到 /home

                // failureUrl("/login?error") — 登录失败后的跳转
                // 在 Thymeleaf 模板中通过 param.error 判断是否显示错误信息
                .failureUrl("/login?error")

                // ★ permitAll() — 登录相关 URL 不需要认证
                // 否则未登录用户连登录页面都看不到（死循环）
                .permitAll()
        );

        System.out.println("  ✅ [表单登录] 已配置");
        System.out.println("    登录页: GET  /login  → AuthController.loginPage()");
        System.out.println("    登录处理: POST /login → UsernamePasswordAuthenticationFilter");
        System.out.println("    登录成功: → /home");
        System.out.println("    登录失败: → /login?error");

        // ----------------------------------------------------------------
        // 2c. ★ 注销配置 — 创建 LogoutFilter
        // ----------------------------------------------------------------
        // 对应 Session 版：AuthController.logout() 方法
        //
        // Session 版：session.invalidate() → redirect:/login
        // Security 版：LogoutFilter 自动执行以下操作：
        //   ① 清除 SecurityContextHolder.getContext().setAuthentication(null)
        //   ② session.invalidate()（销毁 HttpSession）
        //   ③ Cookie 的 JSESSIONID 被清除
        //   ④ 重定向到 /login?logout
        //
        // 【为什么用 GET 而不是 POST？】
        // Spring Security 6 默认要求 logout 必须是 POST（CSRF 安全考虑）
        // 但在教学 Demo 中，GET 更方便（直接用 <a href="/logout">链接）：
        http.logout(logout -> logout
                .logoutUrl("/logout")                                        // 注销 URL
                .logoutSuccessUrl("/login?logout")                           // 注销成功后的跳转
                .invalidateHttpSession(true)                                  // ★ 销毁 Session
                .deleteCookies("JSESSIONID")                                  // ★ 清除 Cookie
                .logoutRequestMatcher(new AntPathRequestMatcher("/logout", "GET")) // ★ GET 方式注销
                .permitAll()                                                 // 注销不需要认证
        );

        System.out.println("  ✅ [注销] 已配置");
        System.out.println("    注销 URL: GET /logout");
        System.out.println("    Session 销毁 + Cookie 清除 → 重定向到 /login?logout");

        // ----------------------------------------------------------------
        // 2d. ★ 异常处理 — ExceptionTranslationFilter 配置
        // ----------------------------------------------------------------
        // 对应 Session 版：无（Session 版只能重定向到 /login，无法区分权限不足）
        //
        // ExceptionTranslationFilter 处理两种异常：
        //   ① AuthenticationException（未登录）
        //      → AuthenticationEntryPoint → 302 重定向到 /login
        //
        //   ② AccessDeniedException（已登录但权限不足）
        //      → AccessDeniedHandler → 302 重定向到 /access-denied
        //
        // 这是 Spring Security 相比 Session 版的重大改进：
        // 能区分"你是谁我不知道"（未登录）和"我知道你是谁但你不够格"（权限不足）
        http.exceptionHandling(ex -> ex
                .accessDeniedPage("/access-denied")  // ★ 自定义 403 页面
                // 未登录自动跳转 /login 是默认行为（由 LoginUrlAuthenticationEntryPoint 实现）
                // 也可以自定义：.authenticationEntryPoint(new LoginUrlAuthenticationEntryPoint("/login"))
        );

        System.out.println("  ✅ [异常处理] 已配置");
        System.out.println("    未登录:     → 302 /login");
        System.out.println("    权限不足:   → 302 /access-denied");

        // ----------------------------------------------------------------
        // 2e. H2 控制台兼容配置
        // ----------------------------------------------------------------
        // H2 Web 控制台使用 <iframe> + <frameset> 显示界面
        // Spring Security 默认设置 X-Frame-Options: DENY（禁止 iframe）
        // 必须禁用才能正常使用 H2 控制台
        // 同时也需要禁用 CSRF 保护对 /h2-console 路径（或在 SecurityConfig 中 permitAll）
        //
        // 如果不禁用，H2 控制台会出现空白页面
        http.headers(headers -> headers
                .frameOptions(frameOptions -> frameOptions.disable())
        );

        System.out.println("  ✅ [H2 控制台] X-Frame-Options 已禁用");
        System.out.println("===== [SecurityConfig] SecurityFilterChain 构建完成 =====\n");

        // ★★★ 返回构建好的 SecurityFilterChain ★★★
        // http.build() 将以上所有配置编译成一个 SecurityFilterChain 对象
        // 这个 FilterChain 包含了 12+ 个 Filter，每个都有明确的职责
        // Spring 容器将这个 FilterChain 注入到 Tomcat 的 Filter 链中
        return http.build();
    }

    // ================================================================
    // 3. ★★★ AuthenticationManager — 认证管理器 ★★★
    // ================================================================
    //
    // 【AuthenticationManager 是什么？】
    // AuthenticationManager 是 Spring Security 认证的"调度中心"。
    // 它不亲自做认证，而是管理一组 AuthenticationProvider，
    // 遍历它们，找到能处理当前认证请求的那个 Provider。
    //
    // 【AuthenticationProvider 是什么？】
    // AuthenticationProvider 是真正执行认证的组件。
    // 每个 Provider 负责一种认证方式：
    //   - DaoAuthenticationProvider  → 用户名+密码（从数据库验证）
    //   - LdapAuthenticationProvider → LDAP 目录服务认证
    //   - OAuth2LoginAuthenticationProvider → OAuth2 第三方登录
    //   - RememberMeAuthenticationProvider → Remember-Me 自动登录
    //
    // 【DaoAuthenticationProvider 的工作流程】
    // 我们配置的 DaoAuthenticationProvider 做了两件事：
    //
    //   ① retrieveUser(username, authToken)
    //      → 调用 CustomUserDetailsService.loadUserByUsername(username)
    //      → 从数据库加载用户
    //      → 对应 Session 版：userRepository.findByUsername(username)
    //
    //   ② additionalAuthenticationChecks(userDetails, authToken)
    //      → 从 authToken 取用户输入的密码
    //      → 从 userDetails 取数据库中的密码（BCrypt 哈希）
    //      → ★★★ 调用 passwordEncoder.matches(rawPassword, encodedPassword) ★★★
    //      → 这就是 BCrypt.matches() 被调用的地方！
    //      → 对应 Session 版：passwordEncoder.matches(rawPassword, user.getPassword())
    //
    //   ③ createSuccessAuthentication(userDetails, authToken)
    //      → 创建最终的已认证 Authentication 对象
    //      → 对应 Session 版：将 UserSessionInfo 存入 HttpSession
    //
    // 【为什么显式声明 AuthenticationManager Bean？】
    // 在教学 Demo 中显式声明有 3 个目的：
    //   ① 让学习者看到 AuthenticationManager 的存在
    //   ② 明确配置 UserDetailsService 和 PasswordEncoder 的连接关系
    //   ③ 注册后自动登录时需要注入 AuthenticationManager

    @Bean
    public AuthenticationManager authenticationManager() {

        System.out.println("\n===== [SecurityConfig] AuthenticationManager Bean 初始化 =====");
        System.out.println("创建 DaoAuthenticationProvider:");
        System.out.println("  - UserDetailsService: CustomUserDetailsService");
        System.out.println("  - PasswordEncoder: BCryptPasswordEncoder");
        System.out.println("===========================================================\n");

        // 创建 DaoAuthenticationProvider
        DaoAuthenticationProvider authProvider = new DaoAuthenticationProvider();

        // ★ 设置 UserDetailsService → 告诉 Provider 从哪里加载用户
        //   对应 Session 版：UserService.login() 中的 userRepository.findByUsername()
        authProvider.setUserDetailsService(customUserDetailsService);

        // ★ 设置 PasswordEncoder → 告诉 Provider 用什么算法验证密码
        //   对应 Session 版：UserService.login() 中的 passwordEncoder.matches()
        authProvider.setPasswordEncoder(passwordEncoder());

        // ★ 创建 ProviderManager（AuthenticationManager 的实现类）
        //   ProviderManager 管理一组 AuthenticationProvider
        //   遍历它们，用 supports() 方法找到匹配的 Provider
        return new ProviderManager(authProvider);
    }
}
