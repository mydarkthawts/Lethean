"""Platform connector registry."""
from .bluesky import BlueskyConnector
from .chatgpt import ChatGPTConnector
from .deviantart import DeviantArtConnector
from .flickr import FlickrConnector
from .imgur import ImgurConnector
from .claude_ai import ClaudeConnector
from .grok import GrokConnector
from .perplexity import PerplexityConnector
from .discord import DiscordConnector
from .disqus import DisqusConnector
from .facebook import FacebookConnector
from .gmail import GmailConnector
from .github import GitHubConnector
from .courtlistener import CourtListenerConnector  # Round 55 batch 2 item 8
from .instagram import InstagramConnector
from .linkedin import LinkedInConnector
from .gitlab import GitLabConnector
from .hackernews import HackerNewsConnector
from .medium import MediumConnector
from .messenger import MessengerConnector
from .mastodon import MastodonConnector
from .myanimelist import MyAnimeListConnector
from .notion import NotionConnector
from .outlook import OutlookConnector
from .pinterest import PinterestConnector
from .protonmail import ProtonConnector
from .quora import QuoraConnector
from .reddit import RedditConnector
from .soundcloud import SoundCloudConnector
from .spotify import SpotifyConnector
from .strava import StravaConnector
from .searchengines import SearchEnginesConnector
from .slack import SlackConnector
from .stackexchange import StackExchangeConnector
from .telegram import TelegramConnector
from .tiktok import TikTokConnector
from .threads import ThreadsConnector
from .teams import TeamsConnector
from .tumblr import TumblrConnector
from .twitch import TwitchConnector
from .vimeo import VimeoConnector
from .whatsapp import WhatsAppConnector
from .snapchat import SnapchatConnector
from .steam import SteamConnector
from .yelp import YelpConnector
from .nextdoor import NextdoorConnector
from .tripadvisor import TripAdvisorConnector
from .gyazo import GyazoConnector
from .facebookpages import FacebookPagesConnector
from .wordpresscom import WordPressComConnector
from .x_twitter import XConnector
from .youtube import YouTubeConnector
from .printables import PrintablesConnector
from .makerworld import MakerWorldConnector
from .amazon import AmazonConnector
from .ebay import EbayConnector

REGISTRY = {
    c.name: c
    for c in [
        PrintablesConnector,
        MakerWorldConnector,
        AmazonConnector,
        EbayConnector,
        XConnector,
        DiscordConnector,
        RedditConnector,
        DisqusConnector,
        MediumConnector,
        BlueskyConnector,
        MastodonConnector,
        GitHubConnector,
        FacebookConnector,
        InstagramConnector,
        LinkedInConnector,
        SlackConnector,
        GmailConnector,
        OutlookConnector,
        ProtonConnector,
        ChatGPTConnector,
        ClaudeConnector,
        GrokConnector,
        PerplexityConnector,
        ThreadsConnector,
        YouTubeConnector,
        TelegramConnector,
        TikTokConnector,
        StackExchangeConnector,
        PinterestConnector,
        TumblrConnector,
        MessengerConnector,
        DeviantArtConnector,
        FlickrConnector,
        ImgurConnector,
        MyAnimeListConnector,
        SoundCloudConnector,
        SpotifyConnector,
        StravaConnector,
        TeamsConnector,
        SearchEnginesConnector,
        HackerNewsConnector,
        NotionConnector,
        GitLabConnector,
        VimeoConnector,
        WordPressComConnector,
        TwitchConnector,
        QuoraConnector,
        WhatsAppConnector,
        SnapchatConnector,
        SteamConnector,
        YelpConnector,
        NextdoorConnector,
        TripAdvisorConnector,
        GyazoConnector,
        FacebookPagesConnector,
        CourtListenerConnector,  # Round 55 batch 2 item 8
    ]
}
