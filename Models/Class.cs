namespace KeycloakMvcApp.Models
{
    public class ErrorViewModel
    {
        public string? RequestId { get; set; }

        public bool ShowRequestId => !string.IsNullOrEmpty(RequestId);
    }

    public class UserInfoViewModel
    {
        public bool IsAuthenticated { get; set; }
        public string Username { get; set; } = string.Empty;
        public List<ClaimInfo> Claims { get; set; } = new List<ClaimInfo>();
    }

    public class ClaimInfo
    {
        public string Type { get; set; } = string.Empty;
        public string Value { get; set; } = string.Empty;
    }
}