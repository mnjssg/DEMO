package com.demo.security.controller;

import com.demo.security.entity.User;
import com.demo.security.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * ================================================================
 * 认证控制器 — 登录页 + 注册 + 403页面
 * ================================================================
 *
 * 【与 Session 版 AuthController.java 的核心区别】
 *
 * ┌─────────────────────────────────────────────────────────────────┐
 * │  功能              │  Session 版             │  Security 版      │
 * ├─────────────────────────────────────────────────────────────────┤
 * │  显示登录页 (GET)   │  @GetMapping("/login")  │  同               │
 * │  处理登录 (POST)    │  @PostMapping("/login") │  ★ 不需要！        │
 * │  显示注册页 (GET)   │  @GetMapping("/register")│  同               │
 * │  处理注册 (POST)    │  @PostMapping("/register")│ 同（可自动登录）   │
 * │  处理注销           │  @GetMapping("/logout")  │  ★ 不需要！        │
 * │  403 页面           │  无                     │  ★ 新增            │
 * └─────────────────────────────────────────────────────────────────┘
 *
 * 【为什么没有 @PostMapping("/login")？】
 * 因为登录表单（POST /login）由 Spring Security 的
 * UsernamePasswordAuthenticationFilter 直接拦截处理！
 *
 * UsernamePasswordAuthenticationFilter 在 SecurityFilterChain 中运行，
 * 在请求到达 DispatcherServlet（即到达 Controller）之前就完成了认证。
 *
 * 这是与 Session 版最大的不同——Session 版需要开发者手动写：
 *   1. 取 @RequestParam username + password
 *   2. 调 userService.login()
 *   3. 创建 Session
 *   4. 存入 Session attribute
 *   5. 重定向
 *
 * Security 版中以上 5 步全部由过滤器链自动完成！
 *
 * 【为什么没有 @GetMapping("/logout")？】
 * 因为注销由 LogoutFilter 处理，也在 Controller 之前执行。
 *
 * ================================================================
 */
@Controller
public class AuthController {

    @Autowired
    private UserService userService;

    /**
     * AuthenticationManager — 从 SecurityConfig 中定义的 Bean 注入
     * 只在注册后自动登录时使用（手动调用 authenticate()）
     *
     * 正常登录流程中，AuthenticationManager 由 UsernamePasswordAuthenticationFilter 调用，
     * 不在 Controller 中调用。
     */
    @Autowired
    private AuthenticationManager authenticationManager;

    /**
     * 注意：这里不需要注入 SecurityContextRepository！
     * 在 register() 方法中直接使用 new HttpSessionSecurityContextRepository()
     * 来保存 SecurityContext 到 HttpSession。
     *
     * 它的作用等同于 Session 版的：session.setAttribute("SESSION_USER", userInfo)
     */

    // ================================================================
    // 1. 登录页面
    // ================================================================

    /**
     * ★ 显示登录页面（GET /login）
     *
     * Spring Security 配置中指定了 .loginPage("/login")，
     * 因此当未登录用户访问受保护页面时，会被重定向到这里。
     *
     * 【Spring Security 的自动重定向流程】
     * ① 用户访问 /home（需要认证）
     * ② AuthorizationFilter 发现未登录
     * ③ ExceptionTranslationFilter 捕获 AccessDeniedException
     * ④ LoginUrlAuthenticationEntryPoint → 302 重定向到 /login
     * ⑤ 浏览器发起 GET /login → 进入这个方法
     * ⑥ 返回 login.html 给用户
     *
     * 对应 Session 版：AuthController.loginPage() — 完全相同
     *
     * 【如果用户已经登录了，为什么还要访问 /login？】
     * 虽然已经登录，但 /login 被 .permitAll() 放行，所以可以访问。
     * 在生产项目中通常会重定向到首页，但教学 Demo 中保留此行为。
     */
    @GetMapping("/login")
    public String loginPage() {
        System.out.println("\n===== [AuthController] GET /login =====");
        System.out.println("返回登录页面 login.html");
        System.out.println("登录表单的 POST 处理将由 UsernamePasswordAuthenticationFilter 接管");
        System.out.println("======================================\n");
        return "login";
    }

    // ================================================================
    // ★★★ 注意：这里没有 @PostMapping("/login") 方法！ ★★★
    // POST /login 由 UsernamePasswordAuthenticationFilter 处理
    // ================================================================

    // ================================================================
    // 2. 注册页面
    // ================================================================

    /**
     * 显示注册页面（GET /register）
     *
     * /register 在 SecurityConfig 中配置了 .permitAll()，不需要登录即可访问
     *
     * 对应 Session 版：AuthController.registerPage() — 完全相同
     */
    @GetMapping("/register")
    public String registerPage() {
        System.out.println("\n===== [AuthController] GET /register =====");
        System.out.println("返回注册页面 register.html");
        System.out.println("========================================\n");
        return "register";
    }

    /**
     * 处理注册（POST /register）
     *
     * 与 Session 版相同，注册逻辑不由 Spring Security 接管。
     * 但注册成功后可以做"自动登录"——这是 Security 版特有的能力。
     *
     * 【注册后自动登录】
     * 注册成功后，不要重定向到 /login 让用户再登录一次，
     * 而是直接调用 AuthenticationManager.authenticate() 完成认证，
     * 然后自动重定向到 /home。
     *
     * 对应 Session 版：AuthController.register() — 逻辑相同
     * 区别：Session 版手动创建 Session，Security 版调用 AuthenticationManager
     */
    @PostMapping("/register")
    public String register(
            @RequestParam String username,
            @RequestParam String email,
            @RequestParam String password,
            Model model,
            HttpServletRequest request,
            HttpServletResponse response) {

        System.out.println("\n===== [AuthController] POST /register =====");
        System.out.println("用户名: " + username + ", 邮箱: " + email);
        System.out.println("==========================================\n");

        try {
            // ① 注册用户（密码在 UserService 中被 BCrypt 加密）
            User user = userService.register(username, email, password);

            // ② ★★★ 注册后自动登录 ★★★
            // 这不是 Spring Security 的默认行为——这是手动实现的。
            //
            // 自动登录的步骤：
            //   a. 构造 UsernamePasswordAuthenticationToken（未认证的）
            //   b. 调用 authenticationManager.authenticate(token)
            //      → 内部调用 DaoAuthenticationProvider
            //      → 用 BCrypt.matches() 验证密码
            //      → 返回已认证的 Authentication 对象
            //   c. 创建新的 SecurityContext，放入认证结果
            //   d. 通过 SecurityContextRepository 显式保存到 HttpSession
            //      （SecurityContextPersistenceFilter 也会在请求结束时保存，
            //       但显式调用确保在重定向前就已经持久化）
            //   e. Tomcat 在响应中添加 Set-Cookie: JSESSIONID=xxx
            //
            // 对应 Session 版的自动登录：
            //   session.setAttribute("SESSION_USER", userInfo)
            //   → Tomcat 自动添加 Set-Cookie: JSESSIONID=xxx
            UsernamePasswordAuthenticationToken authToken =
                    new UsernamePasswordAuthenticationToken(username, password);
            Authentication authentication = authenticationManager.authenticate(authToken);

            // ★ 创建空的 SecurityContext，放入认证信息
            SecurityContext context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(authentication);

            // ★ 设置到 SecurityContextHolder（ThreadLocal）
            SecurityContextHolder.setContext(context);

            // ★★★ 显式保存到 HttpSession ★★★
            // HttpSessionSecurityContextRepository 是 SecurityContextPersistenceFilter
            // 底层使用的默认实现。它负责将 SecurityContext 保存到 HttpSession。
            //
            // 显式调用 saveContext() 确保在重定向前认证信息已持久化。
            //
            // 对应 Session 版：
            //   HttpSession session = request.getSession(true);
            //   session.setAttribute("SESSION_USER", userInfo);
            new HttpSessionSecurityContextRepository().saveContext(context, request, response);

            System.out.println("✅ 注册成功并自动登录");
            System.out.println("   用户名: " + authentication.getName());
            System.out.println("   角色: " + authentication.getAuthorities());
            System.out.println("   Session ID: " + request.getSession().getId());
            System.out.println("   SecurityContext 已通过 SecurityContextRepository 持久化到 HttpSession");

            return "redirect:/home";

        } catch (RuntimeException e) {
            // 注册失败：返回注册页，回填用户名和邮箱
            System.out.println("❌ 注册失败: " + e.getMessage());
            model.addAttribute("error", e.getMessage());
            model.addAttribute("lastUsername", username);
            model.addAttribute("lastEmail", email);
            return "register";
        }
    }

    // ================================================================
    // ★★★ 注意：这里没有 @GetMapping("/logout") 方法！ ★★★
    // GET /logout 由 LogoutFilter 处理
    // ================================================================

    // ================================================================
    // 3. 自定义 403 页面
    // ================================================================

    /**
     * ★ 自定义 Access Denied 页面（GET /access-denied）
     *
     * 当已登录用户访问没有权限的页面时，Spring Security 自动跳转到此页面。
     *
     * 在 SecurityConfig 中配置：
     *   .exceptionHandling(ex -> ex.accessDeniedPage("/access-denied"))
     *
     * 【什么情况下会看到这个页面？】
     * 例如 ROLE_USER 用户尝试访问 /admin：
     *   ① AuthorizationFilter 检查 .requestMatchers("/admin/**").hasRole("ADMIN")
     *   ② 遍历用户权限 → 只有 ROLE_USER，没有 ROLE_ADMIN
     *   ③ 抛出 AccessDeniedException
     *   ④ ExceptionTranslationFilter 捕获
     *   ⑤ AccessDeniedHandler 处理 → 302 重定向到 /access-denied
     *   ⑥ 进入这个方法 → 返回 access-denied.html
     *
     * 【与未登录的区别】
     * - 未登录访问 /admin → 302 重定向到 /login
     *   原因：抛出的是 AuthenticationException（没有认证信息）
     *
     * - 已登录但权限不足访问 /admin → 302 重定向到 /access-denied
     *   原因：抛出的是 AccessDeniedException（有认证信息但权限不够）
     *
     * 这是 Spring Security 相比 Session 版的重大改进：
     * Session 版中两者都是 302 到 /login，用户会困惑"我已经登录了，为什么还要登录？"
     *
     * 对应 Session 版：无此功能！
     */
    @GetMapping("/access-denied")
    public String accessDenied(Model model, Authentication authentication) {

        System.out.println("\n===== [AuthController] GET /access-denied =====");
        System.out.println("403 访问被拒绝！");

        if (authentication != null && authentication.isAuthenticated()) {
            System.out.println("当前用户: " + authentication.getName());
            System.out.println("当前权限: " + authentication.getAuthorities());
            model.addAttribute("username", authentication.getName());
            model.addAttribute("authorities", authentication.getAuthorities());
        }
        System.out.println("=============================================\n");

        return "access-denied";
    }
}
